-- OIDC logout registration metadata on clients (RFC 7591 / OIDC RP-Initiated,
-- Front-Channel and Back-Channel Logout). Post-logout redirect URIs are a JSON
-- array, like redirect_uris; empty defaults keep existing rows unchanged.
ALTER TABLE clients ADD COLUMN post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN frontchannel_logout_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN frontchannel_logout_session_required INTEGER NOT NULL DEFAULT 0;
ALTER TABLE clients ADD COLUMN backchannel_logout_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN backchannel_logout_session_required INTEGER NOT NULL DEFAULT 0;

-- A separate public sid for OIDC logout, independent of the cookie secret and
-- of the stored record id (which is a hash of the cookie). RPs that received
-- tokens in the session are recorded so logout can notify only those RPs.
ALTER TABLE sessions ADD COLUMN public_sid TEXT NOT NULL DEFAULT '';
CREATE TABLE session_clients (
    session_id TEXT NOT NULL,
    client_id  TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    PRIMARY KEY (session_id, client_id)
) STRICT;

-- Authorization codes remember the session that authorized them so token
-- redemption can attach the public sid to the id_token and record which RP
-- received tokens in that session.
ALTER TABLE auth_codes ADD COLUMN session_id TEXT NOT NULL DEFAULT '';
