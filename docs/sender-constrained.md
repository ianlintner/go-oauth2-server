# Sender-constrained tokens — DPoP slice (v0.5)

Owner security review is required before this becomes production behavior. It
introduces new trust-boundary code (proof verification, key binding, replay
state); nothing here is a release or deployment.

This PR implements the **RFC 9449 DPoP** portion of the v0.5 milestone. mTLS
(RFC 8705) and the remaining RFC 9700 controls are **not** in this change and
are not claimed (see "Not implemented").

## What is implemented

- `internal/dpop`: proof verifier. Accepts exactly one `DPoP` header whose JWS
  is `typ=dpop+jwt`, signed with ES256/ES384/EdDSA (never `none` or MAC) by
  the public key in its `jwk` header (a `jwk` carrying a private key is
  rejected). Required claims: `jti`, `htm` (== request method), `htu` (== the
  configured public issuer origin + request path; the request's query and
  fragment are ignored, a proof `htu` carrying them is rejected), `iat`
  (60 s old / 30 s ahead window). At a resource `ath` must equal
  `base64url(SHA-256(access token))`; at the token endpoint `ath` is refused.
- `jti` replay detection, scoped per proof key (`SHA-256(jkt || 0x00 || jti)`),
  evaluated **after** every other check so a rejected proof never burns its jti.
- Token endpoint: a valid proof binds the issued JWT access token with
  `cnf.jkt` and answers `token_type: DPoP`. No proof → ordinary Bearer token.
  Bad proof → `400 invalid_dpop_proof` (generic description; which check
  failed is not disclosed).
- `/oauth/userinfo`: a bound token must be presented with `Authorization: DPoP`
  and a matching proof (`ath`, key == `cnf.jkt`); presented as Bearer it is
  `401 invalid_token`. An unbound token under the `DPoP` scheme is also
  `invalid_token` (no upgrade by attaching an attacker key).
- Introspection reports `token_type: DPoP` and `cnf.jkt` for bound tokens.
- Discovery advertises `dpop_signing_alg_values_supported`.
- A token carrying a `cnf` this server did not mint (anything without a
  non-empty `jkt`) is treated as invalid, never as unbound.

## Decisions that need the owner's review

1. **Public clients' refresh tokens are bound to the DPoP key (§5).** When a
   public client redeems a code (or device code) with a DPoP proof, the proof
   key's RFC 7638 thumbprint is stored on the refresh token
   (`refresh_tokens.dpop_jkt`). A refresh must carry a proof from the same
   key, else `invalid_grant`; the check runs before rotation so a thief who
   holds the token but not the key cannot burn it. Rotation carries the
   binding forward along the family, and replay/family revocation behave as
   before. A public client's token with no recorded key (issued without DPoP)
   accepts only a refresh *without* a proof, so a stolen unbound token cannot
   be captured onto an attacker's key. Confidential clients' refresh tokens
   stay unbound (permitted by §5, they authenticate) and a refresh yields an
   access token bound to the proof presented with the refresh request.
   Migration `dpop_jkt` defaults to `''` (unbound) and there is no backfill:
   a public client's refresh token cannot predate DPoP support, so no
   existing row needed binding.
2. **Replay store lives in the primary database when storage is persistent.**
   With a file SQLite DSN or PostgreSQL, jti entries are rows in `dpop_replay`
   (`INSERT ... ON CONFLICT` is the atomic check-and-record), so a proof
   captured within its ~90 s window cannot be replayed across a restart or, with
   PostgreSQL, against another instance. Expired rows are purged lazily. Only
   the SHA-256 of `jkt || jti` is stored. With `:memory:` storage (development,
   conformance) the store is the bounded in-memory one (100 000 entries): per
   process and lost on restart. That is the single-process floor of RFC 9449
   §11.1 in that mode, where the contract's restart and cross-instance
   scenarios are draft and are **not** satisfied. The capacity bound is per
   instance and approximate across instances. When the store is full or the
   database errors the verifier fails closed (`503 temporarily_unavailable` at
   the token endpoint, `invalid_dpop_proof` at a resource) rather than evicting
   live entries, which would let an attacker flush it and replay a proof.
3. **Proofs are checked before client authentication but recorded after it**
   at the token endpoint. The stateless checks (signature, claims, `htm`,
   `htu`, `iat`) run first, so a bad proof is still answered
   `invalid_dpop_proof`; the `jti` is added to the replay store only once the
   client has authenticated and may use the grant, so a caller that fails
   client authentication does not consume replay-store capacity. An
   authenticated client can still use capacity; per-client throttling
   (RFC 9700 §2.5, below) is not yet present.
4. **`htu` is built from the configured issuer, not the `Host` header**, so
   proofs bind to the public origin even behind a proxy. A deployment whose
   public URL differs from `OAUTH2_ISSUER` will reject all proofs.
5. **Server nonces are opt-in and stateless** (RFC 9449 §8–9).
   `OAUTH2_DPOP_NONCE=off|token|all` (default `off`). `token` requires a
   current nonce in proofs at the token endpoint; `all` also requires one at
   `/oauth/userinfo`. With nonces off, a client can pre-generate proofs with a
   chosen future `iat` within the 30 s skew; the exposure is bounded by that
   window. With nonces on, a proof is only valid after a server round trip.
   - A nonce is `base64url(ts || HMAC-SHA256(secret, ts))`, `ts` being the
     start of a fixed 5-minute window. The current and the previous window are
     accepted, so a client holds a nonce for 5–10 minutes. No state is kept:
     any instance with the same secret accepts any instance's nonces. The MAC
     is compared in constant time.
   - `OAUTH2_DPOP_NONCE_SECRET` (≥ 32 bytes) is required whenever nonces are
     on and the server refuses to start without it, in every environment. It
     must differ from `OAUTH2_SESSION_SECRET` (never derived from it), is
     refused when set while nonces are off, and is never logged. Rotating it
     invalidates outstanding nonces; clients recover via `use_dpop_nonce`.
   - A missing, malformed, forged or stale `nonce` claim is answered with
     `400 use_dpop_nonce` + `DPoP-Nonce` at the token endpoint and
     `401` + `WWW-Authenticate: DPoP error="use_dpop_nonce"` + `DPoP-Nonce`
     at a resource. Token endpoint responses (and, in `all` mode, userinfo
     responses to DPoP requests) always carry a fresh `DPoP-Nonce`.
   - The nonce check runs after the other stateless checks and before the
     `jti` is recorded, so a proof sent back for a nonce does not burn its jti.
   - Nonces bound proof age to a window the server controls; they do not make
     the replay store (decision 2) durable. A nonce is not secret.

## RFC 8705 mTLS slice (v0.5)

Owner security review is required before this becomes production behavior; it
adds a second, TLS-terminating listener and a new client-authentication method.
No RFC 8705 compliance claim is made beyond the Go unit/handler tests listed
below.

Decisions (approved by the owner 2026-11-20):

1. **Certificate source: the native Go listener only.** `tls.Config` uses
   `ClientAuth: VerifyClientCertIfGiven`: a client certificate is requested but
   optional, and any certificate that is presented must chain to the configured
   client CA or the handshake fails. The leaf is placed in the request context
   (`oauth.WithClientCert`) by `server.WithClientCertificate`, which wraps only
   the mTLS listener's handler, after re-verifying the chain
   (`ExtKeyUsageClientAuth`). No request header is ever read for a certificate,
   so `X-Forwarded-Client-Cert` and friends are ignored. A TLS-terminating proxy
   in front of the server therefore cannot authenticate clients.
2. **Configuration (off by default, fail-closed):** `OAUTH2_MTLS_ADDR` enables
   the listener and then requires `OAUTH2_MTLS_CERT`, `OAUTH2_MTLS_KEY` (server
   certificate; the key must be mode 0600 or stricter and must pair with the
   certificate), `OAUTH2_MTLS_CLIENT_CA_FILE` (PEM CA certificate(s); a file with
   private-key material is refused) and `OAUTH2_MTLS_BASE_URL` (the https
   origin clients use; it is advertised, never derived from a request). Any
   `OAUTH2_MTLS_*` without `OAUTH2_MTLS_ADDR`, and an address equal to
   `OAUTH2_ADDR`, are errors. In conformance mode the CA may instead come from
   the seed's `mtls.client_ca` (then the file must not be set; both or neither
   is refused). The server never logs key or CA material.
3. **`tls_client_auth` Subject DN matching.** The registered
   `tls_client_auth_subject_dn` (RFC 4514) and the certificate's raw subject are
   both parsed into canonical RDN sequences (`internal/mtls`) and compared
   exactly: same RDNs, same order, same attribute types (keyword or dotted OID,
   case-insensitive keyword) and byte-equal decoded values. `\,` and `\2C`
   style escapes and the order of AVAs inside a multi-valued RDN are equivalent;
   case, whitespace, prefixes and substrings are not. A malformed DN on either
   side, or a non-string subject attribute, is a mismatch. Only `tls_client_auth`
   is supported, not `self_signed_tls_client_auth`.
   Authentication succeeds only for the client named by `client_id`; a
   certificate is never mapped to a different registration. Every failure (no
   certificate, plain-HTTP listener, DN mismatch) is the same `401
   invalid_client` with a generic description. It applies wherever
   `AuthenticateClient` is used: token, introspection, revocation, PAR, device
   authorization, and token exchange. A registered `tls_client_auth` client has
   a DN and no secret or keys (enforced at storage and seed time).
4. **Certificate-bound access tokens.** A client registered with
   `tls_client_certificate_bound_access_tokens: true` gets
   `cnf: {"x5t#S256": base64url(SHA-256(DER cert))}` (no padding) on every
   access token it is issued; the token type stays `Bearer`. The flag is valid
   only with `tls_client_auth`. A token carries exactly one confirmation
   method: a bound client that presents a DPoP proof is refused
   (`invalid_request`), and `token.Service` refuses to mint both.
   `/oauth/userinfo` requires the same certificate over the mTLS listener: a
   plain Bearer on the HTTP listener, no certificate, a different certificate
   or the `DPoP` scheme all give `401 invalid_token`. A DPoP-bound token is not
   upgraded by a certificate. Introspection reports `cnf.x5t#S256` (and keeps
   its client-binding checks). Token exchange accepts a certificate-bound
   subject/actor token only with the same certificate and binds the new token
   to it, so exchange cannot downgrade a bound token to a bearer.
5. **`token.Service` fails closed on `cnf`.** A `cnf` is accepted only with
   exactly one member: a non-empty string `jkt` or a non-empty string
   `x5t#S256`. Neither, both, extra members, empty or non-string values make
   the token invalid (inactive at introspection).
6. **Metadata.** `tls_client_certificate_bound_access_tokens: true` and
   `tls_client_auth` in the token/introspection/revocation endpoint auth
   methods are advertised only when the listener is configured. In conformance
   mode `GET /conformance/capabilities` returns `{"interface_version": 2,
   "capabilities": ["mtls"], "mtls": {"base_url": ...}}` with the listener, and
   an empty capability list without it.
7. **Storage.** Migrations `sqlite/0016_mtls_clients.sql` and
   `postgres/0012_mtls_clients.sql` add `clients.tls_client_auth_subject_dn`
   and `clients.tls_client_certificate_bound_access_tokens`; existing rows are
   unset. An older build ignores the columns and cannot authenticate a
   `tls_client_auth` client (fail-closed).

Conformance status: the authoritative pin (`22561c2`) implements `mtls-request`
and `x5t-s256`, and the seed schema accepts the `mtls` fields. All four
`sender-constrained.mtls.*` fixtures are `stable` at that pin —
`cnf-x5t`, `discovery-cert-bound`, `resource-cert-must-match` and
`tls-client-auth-dn`. When this server is started with the mTLS listener and
`OAUTH2_CONFORMANCE_MTLS_FIXTURES=1`, the run generates the contract's
deterministic synthetic certificates and passes `--sut-config` (see the
README's "RFC 8705 mTLS opt-in"); CI opts in, and all four stable fixtures are
executed and pass. That is fixture-level evidence only: no broader RFC 8705
compliance claim is made. Primary evidence here is the Go tests in
`internal/mtls`, `internal/token`, `internal/server`, `internal/app`,
`internal/config`, `internal/conformance` and the storage contract suite.

## Upgrade and rollback (refresh-token binding)

The binding is enforced by the token endpoint code, not by the database. A
token endpoint built before `refresh_tokens.dpop_jkt` existed ignores the
column: sharing the migrated database, it accepts a bound public-client
refresh token **without a proof** and writes an unbound replacement, which
silently removes the binding for that family. So:

- **Rolling upgrades are not supported for this change.** Drain every old
  token endpoint (no instance running the previous build may share the
  database) before any DPoP-bound public-client token is issued. The
  migration alone is safe to apply early; enabling DPoP for public clients is
  what must wait. There is no issuance gate in the server: if instances cannot
  be drained first, do not let public clients present DPoP proofs (for example
  by routing the `DPoP` header away from the token endpoint) until every
  instance runs this build.
- **Rollback requires revoking bound families first.** Before reverting to a
  build that predates this change, revoke every outstanding refresh token with
  a non-empty `dpop_jkt` (for example
  `DELETE FROM refresh_tokens WHERE dpop_jkt <> ''` — rows in
  `refresh_families` for those families may stay) so the old build cannot
  rotate them into unbound tokens. Affected public clients must re-authorize.
  Leave the `dpop_jkt` column in place; the old build ignores it.
- A mixed-version window that has already happened cannot be detected from the
  data: an unbound replacement looks like a token legitimately issued without
  DPoP. If one occurred, revoke the public clients' refresh tokens issued
  during it.

## Not implemented (separate cards)

- RFC 8705 `self_signed_tls_client_auth`, and certificate-bound refresh tokens
  (RFC 8705 §4); the mTLS slice below covers `tls_client_auth` and
  certificate-bound access tokens only.
- `dpop_jkt` at the authorization endpoint / PAR.
- RFC 9700 controls beyond those already present: in-process per-client-id
  failure budgets and a concurrent-hash bound now exist (README, "Request
  throttling"), but the contract does not express throttling, so the runner has
  no scenario that exercises them (scenarios `sender-constrained.abuse.*`: the three
  `PASS` lines in the runner are placeholder scenarios that assert only HTTP 200,
  not evidence of rate limiting).

## Conformance status

Pinned contract: `22561c2` ([`conformance-contract.yaml`](../conformance-contract.yaml),
the authoritative pin used by CI); [`conformance.yaml`](../conformance.yaml) still
records the same `22561c2` pin for the manifest's claimed profiles. Of the 35
`sender-constrained` scenarios, 12 are `stable` at `22561c2` (7 were stable when
this slice landed). All 12 are exercised by `scripts/conformance-run.sh`, which
CI runs with `OAUTH2_CONFORMANCE_MTLS_FIXTURES=1`; all pass, so none is deferred:

- 8 DPoP scenarios: `dpop.token-type-dpop`, `dpop.jti-required`,
  `dpop.jti-replay`, `dpop.htm-binding`, `dpop.htu-binding`, `dpop.typ-header`,
  `dpop.iat-stale`, `dpop.signature-verified`.
- 4 mTLS scenarios: `mtls.cnf-x5t`, `mtls.discovery-cert-bound`,
  `mtls.resource-cert-must-match`, `mtls.tls-client-auth-dn` (the opt-in run
  described above).

The other 23 scenarios are `draft`; most are reported as DEFER (runner helpers,
nonce mode, clock control and multi-instance/restart support are missing; the
server side of nonces is implemented but the runner cannot yet drive it), and a
few pass incidentally under the current runner — neither is a conformance
claim. Nothing here asserts RFC 9449 or RFC 8705 compliance beyond those
fixtures and the unit/handler tests in `internal/dpop`, `internal/mtls` and
`internal/server`.
