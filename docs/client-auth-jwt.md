# JWT client authentication at the token endpoint

This port supports two RFC 7523 §2.2 client-authentication methods at
`/oauth/token`, in addition to `client_secret_basic`, `client_secret_post` and
`none`:

| Method | Assertion algorithm | Key |
|---|---|---|
| `private_key_jwt` | RS256, ES256, PS256 | public key from the client's `jwks` / `jwks_uri` |
| `client_secret_jwt` | HS256, HS384, HS512 | the client's registered secret, used as a shared HMAC key |

Both use the same assertion pipeline (`internal/jwtassert`): the assertion
must carry `iss`, `sub`, `aud`, `exp`, `iat` and `jti`; `exp` must be in the
future, `iat` may not be far in the future, `iss` and `sub` must equal the
authenticated `client_id`. At `/oauth/token`, `aud` must include either the
token endpoint or the issuer. Per RFC 9126 §2, `/oauth/par` additionally
accepts the PAR endpoint (`<issuer>/oauth/par`) as `aud`; that extra audience
is never accepted at the token, introspection or revocation endpoints. An
empty `aud` is never accepted. A `jti` is single-use and is recorded in the
bounded replay store under the `client:<client_id>` key. Sending both a client
assertion and a `client_secret` (or a Basic Authorization header) is rejected
as `invalid_request` (RFC 6749 §2.3).

`client_secret_jwt` is deliberately restricted to HMAC algorithms. An
asymmetric assertion cannot be verified with a shared secret, and `alg: none`
is never accepted. The verifier (`jwtassert.VerifyHMAC`) is a separate entry
point from `jwtassert.Verify`: it never consults JWKS and does not weaken the
public-key-only invariant on the JWKS path. go-jose's minimum HMAC key length
is bypassed with an `OpaqueVerifier` so the issued secret works as the RFC
prescribes even when it is shorter than the hash output.

## Storage

The HMAC key must be available in cleartext, whereas password-based methods
store only an argon2id verifier in `clients.secret_hash`. A dedicated
`clients.client_secret_jwt` column holds the shared secret for clients
registered with `client_secret_jwt`; it is empty for every other method and on
upgrade (the migrations add it with a `NOT NULL DEFAULT ''`). Dynamic
registration issues a secret for `client_secret_jwt` clients exactly as for
`client_secret_basic` and returns it once in the RFC 7591 response. Conformance
seeds using the method carry it in `client_secret`, which `Apply` both hashes
and stores as the HMAC key.

The secret is still a secret: it is never returned by a client-read API, never
logged, and it is not accepted for `client_secret_basic` / `client_secret_post`
authentication.

## Conformance status

The contract revision pinned in `conformance-contract.yaml` does not yet have a
stable scenario or a seed-schema enum value for `client_secret_jwt`, so no new
profile claim is made in `conformance.yaml`. Expected future scenario IDs:
`client-secret-jwt/basic`, `client-secret-jwt/replay`,
`client-secret-jwt/algorithm`, `client-secret-jwt/claims`. Unit and
HTTP-level tests in `internal/jwtassert` and `internal/server` cover those
cases locally.

## Verification

- `go vet ./...`, `go test ./...`
- `go test ./internal/server -run TestHTTPClientSecretJWT -v`
- Storage contract: `go test ./internal/storage/sqlite ./internal/storage/postgres`
