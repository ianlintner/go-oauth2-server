-- OIDC logout registration metadata on clients (RFC 7591 / OIDC RP-Initiated,
-- Front-Channel and Back-Channel Logout).
ALTER TABLE clients ADD COLUMN post_logout_redirect_uris text NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN frontchannel_logout_uri text NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN frontchannel_logout_session_required boolean NOT NULL DEFAULT FALSE;
ALTER TABLE clients ADD COLUMN backchannel_logout_uri text NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN backchannel_logout_session_required boolean NOT NULL DEFAULT FALSE;

-- Public OIDC sid, random and independent of the cookie secret and record id.
ALTER TABLE sessions ADD COLUMN public_sid text NOT NULL DEFAULT '';
CREATE TABLE session_clients (
    session_id text NOT NULL,
    client_id  text NOT NULL,
    first_seen bigint NOT NULL,
    PRIMARY KEY (session_id, client_id)
);

-- Codes remember the login session that authorized them (public sid and RP
-- bookkeeping at redemption).
ALTER TABLE auth_codes ADD COLUMN session_id text NOT NULL DEFAULT '';
