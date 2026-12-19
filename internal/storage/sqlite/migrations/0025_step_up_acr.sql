-- Step-up / ACR persistence (RFC 9470). Backward-compatible columns: existing
-- rows read back as "no ACR" / empty acr_values rather than failing.
ALTER TABLE users ADD COLUMN acr_levels TEXT NOT NULL DEFAULT '[]';
ALTER TABLE sessions ADD COLUMN acr TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_codes ADD COLUMN acr TEXT NOT NULL DEFAULT '';
ALTER TABLE pushed_requests ADD COLUMN acr_values TEXT NOT NULL DEFAULT '';
