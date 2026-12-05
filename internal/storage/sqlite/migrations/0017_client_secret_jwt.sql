-- RFC 7523 §2.2 client_secret_jwt needs the raw shared secret to verify an
-- HMAC assertion. Argon2id SecretHash stays the verifier for the other
-- secret-based methods and cannot be used for HMAC, so this column is only
-- populated for clients registered with token_endpoint_auth_method
-- client_secret_jwt. Empty default keeps every existing client unchanged.
ALTER TABLE clients ADD COLUMN client_secret_jwt TEXT NOT NULL DEFAULT '';
