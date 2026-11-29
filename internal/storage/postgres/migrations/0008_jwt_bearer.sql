-- RFC 7523 JWT-bearer grant and private_key_jwt client authentication.
ALTER TABLE clients ADD COLUMN jwks text NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN jwks_uri text NOT NULL DEFAULT '';

CREATE TABLE trusted_issuers (
    id text PRIMARY KEY,
    issuer text NOT NULL UNIQUE,
    jwks_uri text NOT NULL,
    allowed_audiences text NOT NULL DEFAULT '[]',
    subject_mapping text NOT NULL DEFAULT 'sub',
    jit_provision integer NOT NULL DEFAULT 0,
    allowed_client_ids text NOT NULL DEFAULT '[]',
    enabled integer NOT NULL DEFAULT 1,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL
);

-- One row per unexpired (scope, jti) assertion; expired rows may be reused.
CREATE TABLE jwt_replays (
    scope text NOT NULL,
    jti text NOT NULL,
    expires_at bigint NOT NULL,
    PRIMARY KEY (scope, jti)
);
CREATE INDEX idx_jwt_replays_expiry ON jwt_replays (expires_at);
