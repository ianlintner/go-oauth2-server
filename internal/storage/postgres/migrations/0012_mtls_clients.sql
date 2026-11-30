-- RFC 8705. clients.tls_client_auth_subject_dn is the registered RFC 4514
-- subject DN for tls_client_auth (empty for every other method) and
-- clients.tls_client_certificate_bound_access_tokens (0 = false, the RFC
-- default) makes the client's access tokens certificate-bound. Existing rows
-- keep both unset.
ALTER TABLE clients ADD COLUMN tls_client_auth_subject_dn text NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN tls_client_certificate_bound_access_tokens integer NOT NULL DEFAULT 0;
