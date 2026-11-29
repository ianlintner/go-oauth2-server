-- RFC 9101 / RFC 9396. clients.require_signed_request_object is the RFC 9101
-- §10.5 client metadata (0 = false, the RFC default). The
-- authorization_details columns carry the validated RFC 9396 JSON array from
-- the artifact that outlives the request; '' means none was granted (every row
-- written before this migration).
ALTER TABLE clients ADD COLUMN require_signed_request_object integer NOT NULL DEFAULT 0;
ALTER TABLE auth_codes ADD COLUMN authorization_details text NOT NULL DEFAULT '';
ALTER TABLE refresh_tokens ADD COLUMN authorization_details text NOT NULL DEFAULT '';
ALTER TABLE pushed_requests ADD COLUMN authorization_details text NOT NULL DEFAULT '';
