# Resource indicators, protected-resource metadata and step-up in the Go server

Pinned contract: `d033aeb` ([source](../conformance-contract.yaml)). The
`resource` profile **is claimed** in [conformance.yaml](../conformance.yaml)
at this pin. This is a two-stage claim (B3 Option B): all `stable` scenarios
must pass now, while at least 90% MUST-stable re-certification is reserved for
`V-10` after `C-V1-PROMOTE-C`. This claim is not full spec compliance and adds
no reviewed deviation (`deviations: []`).

## RFC 9728 protected resource metadata

`GET /.well-known/oauth-protected-resource` serves the root resource's
metadata (issuer, `resource`, `scopes_supported`, bearer methods). Per-path
metadata is available at `GET /.well-known/oauth-protected-resource/{path...}`
with an exact match: an unknown path, a trailing slash or a partial segment
gets a `404` — there is no fallback to the root document. Path segments are
compared after percent-decoding, and each registered resource may publish its
own scope set.

A `401` Bearer challenge on `/oauth/userinfo` includes `resource_metadata`
pointing at the root protected-resource metadata URL; an invalid token also
carries `error="invalid_token"`. The pinned runner's `expect.jsonSchema`
matcher is inert for these responses, so the guarantees are enforced by Go
unit tests in `internal/server/protected_resource_test.go` (B1 mitigation),
which cover exact-path matching, per-path scopes and the challenge header.

## RFC 9701 JWT-secured introspection

`POST /oauth/introspect` negotiates the signed envelope when the client sends
`Accept: application/token-introspection+jwt`; otherwise it returns the
RFC 7662 JSON form. The signed response is a JWT with `iss`, `aud`, `iat`
(NumericDate) and `token_introspection`, using JOSE header
`typ: "token-introspection+jwt"` and RS256. Discovery advertises
`introspection_signing_alg_values_supported: ["RS256"]`.

Under B5, an unauthenticated client requesting the negotiated JWT form gets
`400 invalid_client` (the media type cannot be served without a client
identity); the traditional JSON form still gets `401 invalid_client` for a
public client identified only by `client_id`. Discovery does not list `none`
for introspection. The introspection result is isolated to the authenticated
client: a foreign client's token is reported as inactive rather than exposed.
For a `client_credentials` grant with no scope in the request, the response
preserves `"scope": ""` — no default scope widening.

## RFC 8707 resource indicators and multi-resource `aud`

The `resource` parameter is opt-in and may be repeated (up to 16 distinct
URIs) on authorization and token requests; every other parameter still
rejects duplicates before any value is read. Each requested audience is
narrowed to a subset of the client's registered audience set on code and
refresh exchange (§2.2), and the resulting audiences are encoded into the
existing `audience` storage column with a zero-migration codec, so existing
rows keep their meaning.

B4 boundary: in production, if a client has no resources (`len(c.Resources)
== 0`) the audience is **fail-closed** to the issuer alone; there is no new
production flag to relax this. In conformance mode
(`OAUTH2_CONFORMANCE_MODE=1`) open-URI resources are accepted **even when the
client's allow-list is empty** — the contract seed clients carry no per-client
`resources` field, so that relaxation is what lets the fixtures run. A
non-empty `c.Resources` allow-list is still authoritative: a URI outside it is
rejected in either mode. If a matching `protected_resources[]` entry exists,
its `allowed_clients` list is enforced in both modes; an unregistered URI has
no such ACL check (there is no global rejection of unregistered resources).

B2 boundary: there is no global rejection of unregistered resource URIs, and
the SUT does **not** advertise `protected-resource-registry`, pending an
upstream reconciliation of contract §7.11 with `examples/seed.yaml`. The one
deferred scenario,
`resource.indicators.client-credentials-invalid-target-unregistered`, is
evidence of that open question, not a hidden local deviation.

## RFC 9470 step-up authentication

Step-up state is stored in `users[].acr_levels`, `sessions.acr`,
`auth_codes.acr` and `pushed_requests.acr_values` (SQLite migration `0025`,
Postgres migration `0021`). When a request carries `acr_values`, a session
below the required level yields `unmet_authentication_requirements` instead
of issuing a code; after re-authentication at that level the code, access
token, ID token and introspection response carry both `acr` and an `auth_time`
NumericDate. `acr` also survives refresh-token rotation.

Discovery advertises `acr_values_supported` and includes `"acr"` in the OIDC
`claims_supported` list; Go HTTP tests assert both (B1). Conformance-only
controls are `POST /auth/login` with an `acr` field (fixture
`step-up-acr-login`) and `GET /conformance/protected` (fixture
`step-up-protected-resource`). These are test-mode controls, not production
login endpoints.

## Live profile results and verification

`--profile resource` selects **35 executed** scenarios. Reproduce on
`lane-box` at the pinned contract checkout
(`d033aeb5e9c000a143511317d9306d419a8252a3`):

```sh
go vet ./...
staticcheck ./...
go test -race -count=1 ./...
scripts/sut-smoke.sh
scripts/contract-selftest.sh .contract
CONFORMANCE_PROFILE=resource CONFORMANCE_REPORT_PATH="$TMPDIR/resource-report.json" \
  scripts/conformance-run.sh .contract
jq -e '.verdict == "pass" and .executed == 35 and .failed == 0 and .passed >= 34 and ([.results[].id] | unique | length) == 35 and ([.results[] | select(.status == "stable" and .outcome == "pass")] | length) == 18 and all(.results[]; .outcome == "pass" or (.id == "resource.indicators.client-credentials-invalid-target-unregistered" and .outcome == "deferred"))' "$TMPDIR/resource-report.json"
OAUTH2_CONFORMANCE_MTLS_FIXTURES=1 scripts/conformance-run.sh .contract
CONFORMANCE_PROFILE=operations scripts/conformance-run.sh .contract
CONFORMANCE_PROFILE=hardening scripts/conformance-run.sh .contract
```

At this pin the runner returned `pass`: **34/35 passed, 0 failed, 1 deferred**
— the deferral is
`resource.indicators.client-credentials-invalid-target-unregistered` (B2).
All **18/18 stable** scenarios passed. Passing 8/8 `reference-deviation` and
8/9 `draft` scenarios are evidence only, not MUST-stable coverage.

**Honest denominator:** only **10/15 (66.7%)** of the profile's MUST
requirements have a `stable` scenario at `d033aeb`. The five remaining MUST
requirements (`RFC9728-3.1-path-insertion` draft;
`RFC9701-4-caller-authentication-required`, `RFC9701-5-inactive-minimal`,
`RFC9701-5-signed-verifiable` and `RFC9701-3-rs-audience-scoping`
reference-deviation) await promotion in `C-V1-PROMOTE-C`; final >=90%
MUST-stable re-certification is reserved for `V-10` after that promotion.
