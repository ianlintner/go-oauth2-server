# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Authorization-code grant with PKCE (S256), exact redirect-URI matching with a
  scheme allow-list, and duplicate-parameter rejection.
- RFC 7636 PKCE, RFC 9101 request objects (JAR), RFC 9396 `authorization_details`
  (RAR), and RFC 8693 token exchange.
- RFC 7523 JWT client authentication (`private_key_jwt`, `client_secret_jwt`)
  and the JWT-bearer grant (RS256/ES256/PS256).
- Sender-constrained tokens: RFC 9449 DPoP proof validation, persistent shared
  `jti` replay store and stateless server nonces, and RFC 8705 mTLS
  certificate-bound tokens.
- OIDC support: `id_token` with nonce, OIDC discovery and JWKS.
- Extended grants: RFC 8628 device authorization grant, Pushed Authorization
  Requests (PAR), and RFC 7592 client configuration endpoint.
- Logout: front-channel and back-channel logout, OIDC RP-Initiated Logout and
  discovery, and server-side session invalidation.
- Operations surface: PostgreSQL storage adapter with a versioned migration
  runner, health/ready split endpoints, aggregated Prometheus metrics, and a
  storage-fault injection capability.
- Social login with a provider registry, configurable loopback provider
  endpoints, state binding and callback guards.
- Storage adapters (SQLite via `modernc.org/sqlite`, PostgreSQL via pgx/v5)
  covered by a shared storage contract suite.
- Security hardening: argon2id client-secret and password hashing, request
  throttling, constant-time secret comparison, authorization-code replay
  revocation, and refresh-token rotation with a bound family lifetime.

### Added (post-baseline, still Unreleased)

- `G-OIDC`: OIDC `auth_time`, `max_age` and `prompt` (`none`/`login`/`consent`)
  semantics, including preservation of `max_age` across the login round trip
  and the documented error-code behavior.
- `G-10`: RFC 9207 `iss` parameter, `form_post` response mode, JWKS HTTP
  caching (`Cache-Control: public, max-age=300`), RSA-3072 generated keys by
  default (2048-bit floor retained for imported legacy verification keys), the
  version-1 JSON keyring and `oauth2-server rotate-key`.
- `G-11`: RFC 9728 protected resource metadata (root and path-insertion
  discovery plus the `/oauth/userinfo` `resource_metadata` challenge), RFC 9701
  JWT-secured introspection (`application/token-introspection+jwt`), RFC 8707
  multi-resource indicators and audience propagation, and RFC 9470 step-up
  `acr`/`acr_values` persistence and claims.
- `G-REL`: SQLite pre-apply checksum validation and concurrent-open
  serialization, read-only migration status (`sqlite.Status` /
  `postgres.Status`), the `oauth2-server migrate`, `oauth2-server version` and
  `oauth2-server healthcheck` CLIs, a digest-pinned distroless `Dockerfile`
  with `scripts/container-smoke.sh`, CodeQL/Semgrep alert fixes and fail-closed
  security scanners, a release-gate CLI with owner-tag release workflow and
  write-free rehearsal, plus SBOM and provenance attestations.

### Upgrade Notes

- Schema migrations are forward-only. Back up the database before upgrading;
  the binary refuses a downgrade with `database schema version N is newer than
  this binary supports`. See [`docs/release.md`](docs/release.md) for SQLite
  and PostgreSQL backup and rollback procedures.
- Container deployments run as UID `65532`; mounted `OAUTH2_SIGNING_KEY_FILE`
  and `OAUTH2_MTLS_KEY` files MUST be owned by `65532:65532` with mode `0600`
  (or `0400`).
- The toolchain floor is Go `1.26.12`, matching `go.mod`.

### Security

- Bound refresh-token family lifetime and gated refresh issuance.
- Bound public-client refresh tokens to the DPoP key (RFC 9449 §5).
- Revoked tokens issued from a replayed authorization code (RFC 9700 §2.1.1).
- Tightened introspection, revocation and userinfo access checks.
- Required Go 1.26.10+ to drop known `crypto/x509` and `net/http` advisories.
