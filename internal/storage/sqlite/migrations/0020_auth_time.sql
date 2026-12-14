-- Record when the resource owner actually authenticated on the session and
-- carry it onto the authorization code so redemption can emit the OIDC Core
-- auth_time claim (§2, §3.1.2.1). auth_time is unix-nanoseconds; 0 (the column
-- default) means unknown for rows that predate this tracking.
ALTER TABLE sessions ADD COLUMN auth_time INTEGER NOT NULL DEFAULT 0;
ALTER TABLE auth_codes ADD COLUMN auth_time INTEGER NOT NULL DEFAULT 0;
