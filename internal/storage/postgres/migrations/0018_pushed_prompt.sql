-- Carry the raw prompt value on a pushed authorization request so the
-- authorize endpoint can honour prompt=none (login_required) instead of
-- falling back to an interactive login for a stale session. NULL / '' means
-- the request carried no prompt.
ALTER TABLE pushed_requests ADD COLUMN prompt text DEFAULT NULL;
