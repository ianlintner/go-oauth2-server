-- RFC 7592 registration_access_token: only the SHA-256 digest (hex) of the
-- bearer credential is stored, never the token itself. Empty for seeded and
-- statically configured clients, which are not manageable through RFC 7592.
ALTER TABLE clients ADD COLUMN registration_token_hash text NOT NULL DEFAULT '';
