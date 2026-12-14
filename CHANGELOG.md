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

### Security

- Bound refresh-token family lifetime and gated refresh issuance.
- Bound public-client refresh tokens to the DPoP key (RFC 9449 §5).
- Revoked tokens issued from a replayed authorization code (RFC 9700 §2.1.1).
- Tightened introspection, revocation and userinfo access checks.
- Required Go 1.26.10+ to drop known `crypto/x509` and `net/http` advisories.
