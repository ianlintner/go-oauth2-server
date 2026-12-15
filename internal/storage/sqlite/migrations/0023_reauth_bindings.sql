-- Single-use re-authentication bindings (OIDC max_age re-auth). One row per
-- binding_hash consumed at code issuance; a replayed continuation finds an
-- unexpired row and is refused. expires_at is unix-nanoseconds (the reauth
-- TTL). Expired rows are pruned on the next consume.
CREATE TABLE reauth_bindings (
    binding_hash TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE INDEX idx_reauth_bindings_expiry ON reauth_bindings (expires_at);
