# go-oauth2-server

Go port of [`rust-oauth2-server`](https://github.com/ianlintner/rust-oauth2-server), developed against the shared cross-language conformance fixtures used by [`typescript-oauth2-server`](https://github.com/ianlintner/typescript-oauth2-server).

**Status:** claimed conformance profiles: core, token-lifecycle, oidc-basic, extended-grants, sender-constrained, operations and hardening, and resource (22 stable hardening scenarios and 18 stable resource scenarios at the pin); staged OAuth implementation with PostgreSQL storage and opt-in HTTP telemetry; see [`docs/operations-postgres-observability.md`](docs/operations-postgres-observability.md) for limits. See [`docs/hardening.md`](docs/hardening.md) for the honest claim scope: 22 stable hardening scenarios at `d033aeb` and a 10/18 contract MUST-stable denominator, with 100% (18/18) MUST-stable re-certification reserved for `V-10` after `C-V1-PROMOTE-C`. `v1.0.0` has not been tagged yet; see the public-contract stability boundary below and the release runbook in [`docs/release.md`](docs/release.md).

## What is implemented

- `internal/config` — validated configuration, fail-closed on missing/insecure values; secrets (`OAUTH2_SESSION_SECRET` and the signing key) stay out of logs, JSON and `%v`.
- `internal/oauth` — typed OAuth error (one mapping point to status/headers/body), the injected `Clock`/`Random`/`Signer` ports, the `Store`/repository ports (clients, users, one-time authorization codes, refresh-token rotation families), plus PKCE (S256), exact redirect-URI matching (including the RFC 8252 loopback any-port rule, with one shared scheme allow-list applied at registration, seed load and match time: https, loopback http, or a dotted private-use scheme) and parameter parsing that rejects duplicates before any value is read (RFC 6749 §3.1).
- `internal/authcode` — the authorization-code engine: authorization request validation, one-time code issuance, confidential (`client_secret_basic`/`client_secret_post`) and public client authentication, atomic single-use code redemption, PKCE verification, and a `client_credentials` grant only where a fixture needs a successful token response. JAR (RFC 9101 request objects) and RAR (RFC 9396 `authorization_details`) are implemented in `jar.go`/`rar.go` and advertised in discovery. RFC 7523 JWT client authentication (`private_key_jwt`, `client_secret_jwt`), the JWT-bearer grant (`internal/authcode/jwtbearer.go`, accepted assertion algorithms RS256/ES256/PS256) and RFC 8693 token exchange are documented in [`docs/client-auth-jwt.md`](docs/client-auth-jwt.md) and [`docs/token-exchange.md`](docs/token-exchange.md).
- `internal/session` — HMAC-signed resource-owner session cookie keyed by `OAUTH2_SESSION_SECRET`. The cookie names a server-side session record (a valid signature alone is not enough); a session ends on logout, on expiry (8 hours), or when the user's password hash changes. Deploying this version signs everyone out once, because the cookie format changed.
- `internal/server` — `net/http` handlers for `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/introspect`, `/oauth/revoke`, `/oauth/par`, RP-Initiated Logout at `/oauth/logout` (conformance mode with the resource-owner login and logout enabled), dynamic registration at `/connect/register` and `/connect/register/{id}` (when registration is enabled), `GET /healthz` and `GET /health` (liveness aliases, no storage access), `GET /ready` (readiness: storage ping plus conformance detail when in conformance mode) and opt-in `/metrics`, `GET /events/health` (operations event stream health), `GET /auth/login/{provider}` and `GET /auth/callback/{provider}` (social login; at least one provider configured), the conformance-only controls `POST /conformance/storage-fault` (§7.9 fault injection) and `POST /conformance/rotate-signing-key` ([§7.14 key-rotation control](docs/hardening.md)), the discovery documents (`/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/.well-known/oauth-protected-resource`), the conformance-only device endpoints, plus the test-mode `/auth/login` form, `/auth/consent` approval page and `POST /auth/logout` (conformance only). A code is issued only after an explicit stored approval of the client for the requested scope (or the approval page); the seed's `auto_approve_clients` become those rows, and a user with `scopes` can grant only those scopes (a user with none is unrestricted).
- `internal/storage/sqlite` — `modernc.org/sqlite` adapter with embedded plain-SQL migrations. Stores only hashes of codes, tokens and passwords; `client_secret_jwt` clients additionally store their shared HMAC secret, as the key cannot be recovered from a hash (see [`docs/client-auth-jwt.md`](docs/client-auth-jwt.md)); single-use consumption and family revocation are atomic `UPDATE ... RETURNING` latches.
- `internal/storage/postgres` — pgx/v5 PostgreSQL adapter, verified against the same storage contract suite with disposable schemas in CI.
- `internal/storage/storagetest` — one reusable storage contract suite run against SQLite and PostgreSQL: single-use codes under concurrency, refresh replay, family revocation, transaction atomicity and cross-handle persistence.
- `internal/secret` — argon2id (PHC) hashing for client secrets and user passwords.
- `internal/conformance` — the shared contract's test-mode SUT seed: strict validation + transactional application, reachable only under `OAUTH2_CONFORMANCE_MODE=1`.

## Signing algorithm

Access tokens and ID tokens are signed RS256 only; JWKS advertises `RS256` and discovery lists `id_token_signing_alg_values_supported: ["RS256"]`. The signing key must carry an RSA modulus of at least 2048 bits; a smaller one is refused. Generated keys (the ephemeral key for literal placeholder material in development/test, and every key produced by `rotate-key`) are RSA-3072; imported PEM keys remain accepted down to the 2048-bit floor. Rotation persists a version-1 JSON keyring containing the active PKCS#8 private key and in-grace retired PKIX public keys; the previous key stays verifiable only until its `retire_at` (use `--grace 0s` for immediate revocation). Algorithm agility for server-issued tokens (RS384/PS256/PS384/ES384, then ML-DSA under RFC 9964 as `kty: AKP`) is future work and is not implemented; the only algorithm agility today is on *inbound* material — `private_key_jwt` accepts RS256/ES256/PS256, and DPoP proofs accept ES256/ES384/EdDSA.

## Endpoint access notes

- `/oauth/introspect` requires an authenticated (confidential) client; a public client identified only by `client_id` receives `401 invalid_client`, and discovery no longer lists `none` for introspection. With `Accept: application/token-introspection+jwt`, an unauthenticated client receives `400 invalid_client` instead (the signed RFC 9701 envelope cannot be served without a client identity); the plain JSON form keeps the `401`. `/oauth/revoke` still accepts public clients (RFC 7009 §2.1).
- `/oauth/userinfo` serves only tokens carrying the `openid` scope; other tokens receive `403 insufficient_scope`. The client credentials grant refuses the `openid` scope, so UserInfo never returns a client identifier as `sub`.

## What is deliberately not implemented

- Implicit and ROPC grants (rejected), and administrative APIs; no OpenTelemetry span export or collector. Social login is implemented (see [`docs/social-login.md`](docs/social-login.md)) and the `operations` profile is claimed below; the 9 persistence drafts and the admin-api profile (0 scenarios) are not in this claim. Only the profiles named in `conformance.yaml` are exercised against the pinned contract, not every scenario in the contract.
- Deployment and release procedures are documented in [`docs/release.md`](docs/release.md); conformance profiles above describe only the fixtures that pass at the pinned contract.

## Conformance contract

The shared contract repo `ianlintner/oauth2-conformance` is pinned by commit in [`conformance-contract.yaml`](conformance-contract.yaml); [`conformance.yaml`](conformance.yaml) records the currently claimed profiles (`core`, `token-lifecycle`, `oidc-basic`, `extended-grants`, `sender-constrained`, `operations`, `hardening` and `resource`) and its own `contract:` pin. The two pins name the same commit: this repository pins contract `d033aeb` in both files, and CI checks that revision out and runs its published runner. The contract is not vendored.

`CONFORMANCE_PROFILE=operations scripts/conformance-run.sh .contract` runs the full 27-scenario `scenarios/operations/` tree from the pinned contract (no allowlist), with [`conformance/sut-config.operations.yaml`](conformance/sut-config.operations.yaml) supplied as the runner's `--sut-config`. All 15 stable scenarios pass; the 12 drafts are reported by the runner (2 pass, 10 DEFER) and do not fail the run. Draft gaps: 9 `persistence/*` scenarios need a shared durable store in conformance mode (deferred to the proposed epic G-OPS-PERSIST) and `post-login-redirect-validated` needs a binding for the contract's unbound `unsafe_return_to` variable. Operations owns `--sut-config` and therefore runs in its own CI step, never sharing a run with the mTLS or logout opt-ins.

`CONFORMANCE_PROFILE=hardening CONFORMANCE_REPORT_PATH="$TMPDIR/hardening-report.json" scripts/conformance-run.sh .contract` runs the claimed `hardening` profile: 42 executed scenarios (38 files under `scenarios/hardening/` plus 4 cross-directory members), 36 pass / 0 fail / 6 deferred with all 22/22 `stable` passing at `d033aeb`. The 6 deferrals are 3 intentional deferrals (`prefer-ec-eddsa` to G-ALG, `pq-default-server-created` to G-PQ, `cross-jwt-confusion` to `C-V1-PROMOTE-C`) and 3 upstream draft JWKS assertion bugs tracked in `C-V1-PROMOTE-C`; all 4 rotation behaviors are enforced in Go CI tests. Passing drafts — including the 4 `hardening.jwks.*` rotation scenarios and `rsa-3072-default`, all `level: SHOULD` — are evidence, not a MUST-stable claim: only 10/18 (56%) of hardening MUST/MUST NOT requirements have `stable` scenarios at this pin, and all 10 of those pass; the other 8 MUST/MUST NOT requirements have only draft or reference-deviation scenarios. Full 18/18 MUST-stable re-certification is reserved for `V-10` after `C-V1-PROMOTE-C`. See [`docs/hardening.md`](docs/hardening.md) for the exact report check with `jq -e`.

`CONFORMANCE_PROFILE=resource CONFORMANCE_REPORT_PATH="$TMPDIR/resource-report.json" scripts/conformance-run.sh .contract` runs the claimed `resource` profile at `d033aeb`: **35 executed, 34 pass, 0 fail, 1 deferred** with all **18 stable** scenarios passing. The single deferral (`resource.indicators.client-credentials-invalid-target-unregistered`) waits on upstream B2 reconciliation of §7.11 with `examples/seed.yaml`; `protected-resource-registry` is not advertised. Under the B3 two-stage claim, passing drafts (`8/9`) and reference-deviation scenarios (`8/8`) are evidence only: the honest contract denominator is **10/15 (66.7%)** of `resource` MUST requirements having a `stable` scenario at this pin. The 5 remaining MUST requirements await promotion in `C-V1-PROMOTE-C`, and >=90% MUST-stable re-certification is reserved for `V-10` after that promotion. See [`docs/resource.md`](docs/resource.md) for the RFC 8707/9728/9701/9470 semantics, the exact `jq -e` report gate and the B1-B5 boundaries.

- [`scripts/contract-selftest.sh`](scripts/contract-selftest.sh) is an SUT-free self-test of the runner (known match exits 0, known mismatches exit 1).
- [`scripts/conformance-run.sh`](scripts/conformance-run.sh) starts this server (or the Rust reference) in conformance mode and runs the profiles currently claimed in `conformance.yaml` plus supplementary scenarios in [`conformance/scenarios`](conformance/scenarios).

The runner distinguishes stable passing scenarios from deferred draft scenarios. The `operations` claim covers the 15 stable scenarios at the pin only; the `hardening` claim covers its 22 stable scenarios (of 42 executed) with a 10/18 contract MUST-stable denominator; the `resource` claim covers its 18 stable scenarios (of 35 executed) with an honest 10/15 (66.7%) MUST-stable denominator under the B3 two-stage policy. A passing run is not complete standards compliance.

### OIDC session semantics

The `oidc-basic` profile is exercised with 17 scenarios filed under `scenarios/oidc-basic/` (11 stable, 6 draft); the runner additionally selects two stable scenarios that opt in via `profiles: [oidc-basic]`, for 19 selected in total (13 stable, 6 draft). All 13 stable scenarios pass. The draft `oidc-basic.prompt.max-age-and-auth-time` also passes, but it remains a draft at the pin (promotion is owned by C-V1-PROMOTE-A), so its Go pass is evidence only, not part of the claim. [`docs/oidc-session.md`](docs/oidc-session.md) records the `auth_time`, `max_age` (preservation across the login round trip, not a one-shot query strip), `prompt`, and error-code semantics, and notes that `acr`/`acr_values` (with `acr_values_supported` and `unmet_authentication_requirements`) are now implemented under G-11 and documented in [`docs/resource.md`](docs/resource.md), though they are not part of the `oidc-basic` scenarios. The five `oidc-basic.logout.*` drafts remain defer-only evidence owned by the G-LOGOUT epic and are not part of this claim.

### RFC 8705 mTLS opt-in

The `sender-constrained.mtls.*` scenarios need a second (TLS) listener that presents a client certificate and trusts the contract's client CA. The Go SUT supports this natively; it is opt-in so the default conformance run is unchanged:

```sh
CONFORMANCE_PROFILE=sender-constrained OAUTH2_CONFORMANCE_MTLS_FIXTURES=1 scripts/conformance-run.sh .contract
```

(The `CONFORMANCE_PROFILE` filter is optional and only narrows the run to one profile; without it all five profiles run in the usual order.) The runner script generates the pinned contract's deterministic synthetic certificates (`examples/mtls/generate.py`) into a scratch directory, starts the Go listener on a second kernel-assigned port, and passes `--sut-config` to the contract runner. Only the public CA from the pinned seed is used as the client trust anchor; private keys are generated mode `0600`, never printed, and removed with the scratch directory on exit. Set `OAUTH2_CONFORMANCE_MTLS_FIXTURE_DIR=/path/to/fixtures` to reuse an already generated set (the run fails closed if any certificate or key path is missing), `OAUTH2_CONFORMANCE_MTLS_PORT=PORT` to pin the TLS port, or `CONFORMANCE_PORT=PORT` for the plain HTTP listener. The opt-in requires `SUT=go`; the Rust reference has no mTLS listener. No cross-SUT RFC 8705 claim is made.

## Running

Generate a signing key before the first run. The file must hold an RSA private key in PEM form (PKCS#1 or PKCS#8) with a modulus of at least 2048 bits; a development run without a real key can instead write the literal text `placeholder-key-material`, and the server then generates a throwaway RSA-3072 key for that process only (production never invents a key). `OAUTH2_SIGNING_KEY_FILE` also accepts a strict version-1 JSON keyring (`{"version":1,"active":{...},"retired":[...]}`) written at mode `0600`; `oauth2-server rotate-key [--key-file PATH] [--grace 24h]` rotates it atomically to a new RSA-3072 key, retaining the previous public key only for the grace window (`--grace 0s` revokes immediately, max `8760h`), and prints `new_kid`, `previous_kid` and `retire_at` as one JSON line. Without `--key-file`, the CLI uses `OAUTH2_SIGNING_KEY_FILE`; symlinks, loose permissions, empty and placeholder files are refused. Rotate deliberately: pre-rotation tokens stop verifying once the grace window ends:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out /path/to/signing.key
chmod 600 /path/to/signing.key
```

```sh
OAUTH2_ENVIRONMENT=development \
OAUTH2_ISSUER=https://auth.example.com \
OAUTH2_SIGNING_KEY_FILE=/path/to/signing.key \
OAUTH2_SESSION_SECRET="$(openssl rand -base64 32)" \
  go run ./cmd/oauth2-server
```

Configuration is read from the environment; see `internal/config` for every variable and its validation. `OAUTH2_ENVIRONMENT` selects the validation profile (`development`, `test` or `production`). **When it is unset or empty the server runs as `production`**, so relaxed behavior (http issuer, in-memory storage, insecure redirects, conformance mode) requires an explicit `development` or `test` value; deployments that relied on the former implicit `development` default must now set it. `OAUTH2_STORAGE_DSN` defaults to `:memory:` outside production and is refused in production; a `postgres://` URL selects the pgx adapter, and in production it must carry `sslmode=require`, `verify-ca` or `verify-full`. The signing key must be an RSA key of at least 2048 bits, and its file must not be accessible by group or other (for example mode `0600`; not checked on Windows). HTTP server limits are configurable with `OAUTH2_READ_TIMEOUT` (default `30s`), `OAUTH2_WRITE_TIMEOUT` (`60s`), `OAUTH2_IDLE_TIMEOUT` (`120s`) and `OAUTH2_MAX_HEADER_BYTES` (`32768`); raise them deliberately when running behind a slow proxy. `OAUTH2_METRICS_ENABLED=true` enables `/metrics` on the same listener; restrict scraper access at the network edge. The resource-owner login form is present only under `OAUTH2_CONFORMANCE_MODE=1`. Social login (`/auth/login/{provider}` and `/auth/callback/{provider}`) is available whenever at least one `OAUTH2_<PROVIDER>_CLIENT_ID` / `OAUTH2_<PROVIDER>_CLIENT_SECRET` pair is set; see `docs/social-login.md` for the registry, state/PKCE and callback checks. Refresh tokens last 30 days each and a rotation family lasts at most 90 days from its first token (`authcode.Config.MaxRefreshFamilyAge`); a rotation past that fails with `invalid_grant` and revokes the family, so a long-lived family needs one re-authorization after upgrading. Families that already exist at upgrade are dated from their earliest retained token (its expiry minus 30 days); where that is unavailable the presented token's issue time is used, so an existing family gets at most one cap from that point and later rotations cannot extend it. A refresh token is issued only to clients registered with the `refresh_token` grant.

### Request throttling

Password-hash work is bounded in-process:

- `OAUTH2_MAX_CONCURRENT_HASHES` caps concurrent argon2id computations (default: one per CPU). A request that cannot take a slot immediately is answered `429` with `{"error":"temporarily_unavailable"}`; nothing is queued.
- `OAUTH2_AUTH_FAILURES_PER_MINUTE` (default `10`) caps failed authentications per presented client id (token, introspection, revocation and PAR endpoints) and per presented username at `/auth/login`; login also has a per-source budget (5× the value) keyed on the connection's peer address only, never a forwarded header. Over-budget keys get the same `429` before any hash is computed, whether or not the id exists. Successful authentications do not consume budget.
- A negative value disables the corresponding limit. Conformance mode defaults both to disabled unless set.

The limiters are per process: with several replicas the effective budgets multiply by the replica count. Clients that previously saw `401 invalid_client` for a burst of failures now see `429 temporarily_unavailable` once over budget.

## Public contract stability boundary

Semantic versioning covers a public contract only once `v1.0.0` is tagged. That
contract is the `cmd/oauth2-server` CLI subcommands (`migrate`, `rotate-key`,
`version`, `healthcheck`), the HTTP/OAuth2/OIDC endpoints, the `OAUTH2_*`
environment variables, and the SQLite/PostgreSQL schema migrations. All
`internal/*` Go packages are private implementation details and are not a
stable Go library API. Tagging `v1.0.0` and final `>=90%` MUST-stable
re-certification happen in `V-10`; until then no released-version compatibility
promise exists. Supported versions and the planned `1.0.x` security window are
in [`SECURITY.md`](SECURITY.md).

## Operational commands and containers

Inspect or apply embedded schema migrations before starting a new binary:

```sh
oauth2-server migrate --status            # human-readable migration state
oauth2-server migrate --status --json     # machine-readable migration state
oauth2-server migrate [--dsn DSN]         # apply forward-only migrations
oauth2-server version                     # build version, commit and date
oauth2-server healthcheck                 # probe a /health endpoint (container HEALTHCHECK)
```

`migrate --status` needs no signing secrets and is safe to run in an init
container or deployment hook. The [`Dockerfile`](Dockerfile) builds a
digest-pinned `gcr.io/distroless/static-debian12:nonroot` image running as UID
`65532` with `OAUTH2_ADDR=0.0.0.0:8080`, `OAUTH2_ENVIRONMENT=production` and a
built-in healthcheck; `scripts/container-smoke.sh` verifies the image, keys and
CLI end to end. Key files mounted into the container MUST be owned by
`65532:65532` with mode `0600`. See [`docs/release.md`](docs/release.md) for
backup, upgrade, verification and partial-publish recovery procedures.

## Building and testing

```sh
go build ./...
go test -race ./...
go vet ./...
scripts/sut-smoke.sh             # black-box: startup, readiness, fail-closed config
scripts/conformance-run.sh .contract  # core profile + supplementary scenarios (SUT=go|rust)
CONFORMANCE_PROFILE=operations scripts/conformance-run.sh .contract  # full operations tree: 15 stable pass, drafts reported (SUT=go)
CONFORMANCE_PROFILE=resource CONFORMANCE_REPORT_PATH="$TMPDIR/resource-report.json" scripts/conformance-run.sh .contract  # 18 stable pass, 1 deferred; see docs/resource.md (SUT=go)
CONFORMANCE_PROFILE=sender-constrained OAUTH2_CONFORMANCE_MTLS_FIXTURES=1 scripts/conformance-run.sh .contract  # RFC 8705 mTLS fixtures (SUT=go)
OAUTH2_CONFORMANCE_LOGOUT_FIXTURES=1 scripts/conformance-run.sh .contract  # OIDC logout + RFC 7592 draft evidence (SUT=go)
```

The logout opt-in merges the pinned contract's `examples/seed-logout.yaml` into
the single seed document this SUT loads, enables dynamic registration, and
points the runner's loopback logout receiver at `127.0.0.1:8099`. All logout and
registration scenarios in the pinned contract are still `draft`; the run is
evidence for the contract lane, not a conformance claim. Set
`OAUTH2_CONFORMANCE_LOGOUT_REPORT_DIR` to an existing directory to keep the
runner's per-profile JSON reports.

CI additionally runs staticcheck and govulncheck (both version-pinned) inside the single `verify` check, which also runs the contract self-test and the SUT smoke test.
