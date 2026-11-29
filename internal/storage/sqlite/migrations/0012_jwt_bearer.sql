-- RFC 7523 JWT-bearer grant and private_key_jwt client authentication.
ALTER TABLE clients ADD COLUMN jwks TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN jwks_uri TEXT NOT NULL DEFAULT '';

CREATE TABLE trusted_issuers (
    id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL UNIQUE,
    jwks_uri TEXT NOT NULL,
    allowed_audiences TEXT NOT NULL DEFAULT '[]',
    subject_mapping TEXT NOT NULL DEFAULT 'sub',
    jit_provision INTEGER NOT NULL DEFAULT 0,
    allowed_client_ids TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

-- One row per unexpired (scope, jti) assertion; expired rows may be reused.
CREATE TABLE jwt_replays (
    scope TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (scope, jti)
);
CREATE INDEX idx_jwt_replays_expiry ON jwt_replays (expires_at);
