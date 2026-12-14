-- Record the validated OIDC Core §3.1.2.1 max_age on a pushed authorization
-- request so a request_uri re-presented after a login can enforce it against
-- the fresh session. Seconds. NULL means the request carried no max_age, which
-- is distinct from max_age=0 ("actively authenticated now") and from every row
-- written before this migration. The column is declared nullable (no DEFAULT)
-- so SQLite accepts the one-shot ADD COLUMN.
ALTER TABLE pushed_requests ADD COLUMN max_age INTEGER;
