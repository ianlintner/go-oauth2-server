package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/storage/jwtstate"
)

// Lists are stored as JSON arrays; nil and empty both read back as an empty
// (non-nil) slice, which callers may treat as "none".
func encodeList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, err := json.Marshal(v)
	if err != nil { // unreachable for []string
		panic(err)
	}
	return string(b)
}

func decodeList(s string) ([]string, error) {
	var v []string
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, fmt.Errorf("postgres: corrupt list column: %w", err)
	}
	return v, nil
}

// encodeAudience stores RFC 8707 audiences backward-compatibly: no audience
// is "", one is the bare URI (byte-identical with legacy rows), many are a
// JSON array. decodeAudience refuses malformed or blank arrays rather than
// widening a grant by falling back to the issuer.
func encodeAudience(v []string) string {
	if len(v) == 0 {
		return ""
	}
	if len(v) == 1 {
		return v[0]
	}
	b, err := json.Marshal(v)
	if err != nil { // unreachable for []string
		panic(err)
	}
	return string(b)
}

func decodeAudience(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	if s[0] != '[' {
		return []string{s}, nil
	}
	var v []string
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, fmt.Errorf("postgres: corrupt audience column: %w", err)
	}
	for _, item := range v {
		if strings.TrimSpace(item) == "" {
			return nil, fmt.Errorf("postgres: corrupt audience column: blank element")
		}
	}
	return v, nil
}

// audienceScanner is a database/sql.Scanner that decodes the audience column
// directly into a record field. It fails closed on malformed JSON arrays.
type audienceScanner struct{ dst *[]string }

func (s audienceScanner) Scan(src any) error {
	var raw string
	switch v := src.(type) {
	case nil:
	case []byte:
		raw = string(v)
	case string:
		raw = v
	default:
		return fmt.Errorf("%s: unsupported audience column type %T", "postgres", src)
	}
	decoded, err := decodeAudience(raw)
	if err != nil {
		return err
	}
	*s.dst = decoded
	return nil
}

func nanos(t time.Time) int64     { return t.UTC().UnixNano() }
func fromNanos(n int64) time.Time { return time.Unix(0, n).UTC() }

// nanosOrZero stores an unset time as 0 (time.Time{} has no UnixNano) and
// fromNanosOrZero reverses it.
func nanosOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return nanos(t)
}

func fromNanosOrZero(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return fromNanos(n)
}

// --- clients ---

type clientRepo struct{ db execer }

func (r *clientRepo) Create(ctx context.Context, c oauth.Client) error {
	if err := jwtassert.ValidateClientRegistration(c); err != nil {
		return err
	}
	public := 0
	if c.Public {
		public = 1
	}
	requireSigned := 0
	if c.RequireSignedRequestObject {
		requireSigned = 1
	}
	certBound := 0
	if c.TLSClientCertificateBoundAccessTokens {
		certBound = 1
	}
	frontRequired := 0
	if c.FrontchannelLogoutSessionRequired {
		frontRequired = 1
	}
	backRequired := 0
	if c.BackchannelLogoutSessionRequired {
		backRequired = 1
	}
	if err := jwtassert.ValidateClientRegistration(c); err != nil {
		return err
	}
	if err := oauth.ValidateLogoutMetadata(c); err != nil {
		return err
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO clients (id, name, registration_token_hash, secret_hash, client_secret_jwt, auth_method, public, redirect_uris, scopes, grant_types, resources, allowed_actors, jwks, jwks_uri, require_signed_request_object, tls_client_auth_subject_dn, tls_client_certificate_bound_access_tokens, post_logout_redirect_uris, frontchannel_logout_uri, frontchannel_logout_session_required, backchannel_logout_uri, backchannel_logout_session_required)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Name, c.RegistrationTokenHash, c.SecretHash, c.ClientSecretJWT, c.AuthMethod, public,
		encodeList(c.RedirectURIs), encodeList(c.Scopes), encodeList(c.GrantTypes), encodeList(c.Resources), encodeList(c.AllowedActors),
		c.JWKS, c.JWKSURI, requireSigned, c.TLSClientAuthSubjectDN, certBound,
		encodeList(c.PostLogoutRedirectURIs), c.FrontchannelLogoutURI, frontRequired, c.BackchannelLogoutURI, backRequired)
	return createErr(err)
}

func (r *clientRepo) Get(ctx context.Context, id string) (oauth.Client, error) {
	var (
		c                                                             oauth.Client
		public, requireSigned, certBound, frontRequired, backRequired int
		redirects, scopes, grants                                     string
		resources, actors, postLogouts                                string
	)
	err := r.db.QueryRowContext(ctx,
		`SELECT id, name, registration_token_hash, secret_hash, client_secret_jwt, auth_method, public, redirect_uris, scopes, grant_types, resources, allowed_actors, jwks, jwks_uri, require_signed_request_object, tls_client_auth_subject_dn, tls_client_certificate_bound_access_tokens, post_logout_redirect_uris, frontchannel_logout_uri, frontchannel_logout_session_required, backchannel_logout_uri, backchannel_logout_session_required
		 FROM clients WHERE id = ?`, id).
		Scan(&c.ID, &c.Name, &c.RegistrationTokenHash, &c.SecretHash, &c.ClientSecretJWT, &c.AuthMethod, &public, &redirects, &scopes, &grants, &resources, &actors, &c.JWKS, &c.JWKSURI, &requireSigned, &c.TLSClientAuthSubjectDN, &certBound, &postLogouts, &c.FrontchannelLogoutURI, &frontRequired, &c.BackchannelLogoutURI, &backRequired)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.Client{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.Client{}, err
	}
	c.Public = public == 1
	c.RequireSignedRequestObject = requireSigned == 1
	c.TLSClientCertificateBoundAccessTokens = certBound == 1
	c.FrontchannelLogoutSessionRequired = frontRequired == 1
	c.BackchannelLogoutSessionRequired = backRequired == 1
	if c.PostLogoutRedirectURIs, err = decodeList(postLogouts); err != nil {
		return oauth.Client{}, err
	}
	if c.RedirectURIs, err = decodeList(redirects); err != nil {
		return oauth.Client{}, err
	}
	if c.Scopes, err = decodeList(scopes); err != nil {
		return oauth.Client{}, err
	}
	if c.GrantTypes, err = decodeList(grants); err != nil {
		return oauth.Client{}, err
	}
	if c.Resources, err = decodeList(resources); err != nil {
		return oauth.Client{}, err
	}
	if c.AllowedActors, err = decodeList(actors); err != nil {
		return oauth.Client{}, err
	}
	return c, nil
}

// Update replaces the mutable metadata of an existing client. The id and the
// registration token digest are deliberately excluded.
func (r *clientRepo) Update(ctx context.Context, c oauth.Client) error {
	if err := jwtassert.ValidateClientRegistration(c); err != nil {
		return err
	}
	if err := oauth.ValidateLogoutMetadata(c); err != nil {
		return err
	}
	res, err := r.db.ExecContext(ctx,
		`UPDATE clients SET name = ?, secret_hash = ?, client_secret_jwt = ?, auth_method = ?, public = ?,
		 redirect_uris = ?, scopes = ?, grant_types = ?, resources = ?, allowed_actors = ?, jwks = ?, jwks_uri = ?,
		 require_signed_request_object = ?, tls_client_auth_subject_dn = ?, tls_client_certificate_bound_access_tokens = ?,
		 post_logout_redirect_uris = ?, frontchannel_logout_uri = ?, frontchannel_logout_session_required = ?,
		 backchannel_logout_uri = ?, backchannel_logout_session_required = ? WHERE id = ?`,
		c.Name, c.SecretHash, c.ClientSecretJWT, c.AuthMethod, boolInt(c.Public),
		encodeList(c.RedirectURIs), encodeList(c.Scopes), encodeList(c.GrantTypes), encodeList(c.Resources), encodeList(c.AllowedActors),
		c.JWKS, c.JWKSURI, boolInt(c.RequireSignedRequestObject), c.TLSClientAuthSubjectDN,
		boolInt(c.TLSClientCertificateBoundAccessTokens), encodeList(c.PostLogoutRedirectURIs),
		c.FrontchannelLogoutURI, boolInt(c.FrontchannelLogoutSessionRequired),
		c.BackchannelLogoutURI, boolInt(c.BackchannelLogoutSessionRequired), c.ID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return oauth.ErrNotFound
	}
	return nil
}

// Delete removes the client and its registration token digest. Idempotent.
func (r *clientRepo) Delete(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM clients WHERE id = ?`, id)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- users ---

type userRepo struct{ db execer }

func (r *userRepo) Create(ctx context.Context, u oauth.User) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO users (id, username, password_hash, email, scopes, acr_levels) VALUES (?, ?, ?, ?, ?, ?)`, u.ID, u.Username, u.PasswordHash, u.Email, encodeList(u.Scopes), encodeList(u.ACRLevels))
	return createErr(err)
}

func (r *userRepo) GetByUsername(ctx context.Context, username string) (oauth.User, error) {
	var (
		u      oauth.User
		scopes string
		acrs   string
	)
	err := r.db.QueryRowContext(ctx, `SELECT id, username, password_hash, email, scopes, acr_levels FROM users WHERE username = ?`, username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Email, &scopes, &acrs)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.User{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.User{}, err
	}
	if u.Scopes, err = decodeList(scopes); err != nil {
		return oauth.User{}, err
	}
	if u.ACRLevels, err = decodeList(acrs); err != nil {
		return oauth.User{}, err
	}
	return u, nil
}

func (r *userRepo) GetByID(ctx context.Context, id string) (oauth.User, error) {
	return jwtstate.GetUserBy(ctx, r.db, "id", id)
}

func (r *userRepo) GetByEmail(ctx context.Context, email string) (oauth.User, error) {
	return jwtstate.GetUserBy(ctx, r.db, "email", email)
}

// --- sessions ---

type sessionRepo struct{ db execer }

func (r *sessionRepo) Create(ctx context.Context, s oauth.Session) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO sessions (id, public_sid, username, expires_at, auth_time, acr) VALUES (?, ?, ?, ?, ?, ?)`, s.ID, s.PublicID, s.Username, nanos(s.ExpiresAt), nanosOrZero(s.AuthTime), s.ACR)
	return createErr(err)
}

func (r *sessionRepo) Get(ctx context.Context, id string) (oauth.Session, error) {
	var s oauth.Session
	var expires, authTime int64
	err := r.db.QueryRowContext(ctx, `SELECT id, public_sid, username, expires_at, auth_time, acr FROM sessions WHERE id = ?`, id).
		Scan(&s.ID, &s.PublicID, &s.Username, &expires, &authTime, &s.ACR)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.Session{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.Session{}, err
	}
	s.ExpiresAt = fromNanos(expires)
	s.AuthTime = fromNanosOrZero(authTime)
	rows, err := r.db.QueryContext(ctx, `SELECT client_id FROM session_clients WHERE session_id = ? ORDER BY first_seen, client_id`, id)
	if err != nil {
		return oauth.Session{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var clientID string
		if err := rows.Scan(&clientID); err != nil {
			return oauth.Session{}, err
		}
		s.ClientIDs = append(s.ClientIDs, clientID)
	}
	return s, rows.Err()
}

func (r *sessionRepo) RecordClient(ctx context.Context, id, clientID string, at time.Time) error {
	if clientID == "" {
		return oauth.InvalidRequest("client id is required")
	}
	var one int
	if err := r.db.QueryRowContext(ctx, `SELECT 1 FROM sessions WHERE id = ?`, id).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return oauth.ErrNotFound
		}
		return err
	}
	_, err := r.db.ExecContext(ctx, `INSERT INTO session_clients (session_id, client_id, first_seen) VALUES (?, ?, ?) ON CONFLICT (session_id, client_id) DO NOTHING`, id, clientID, nanos(at))
	return err
}

func (r *sessionRepo) Active(ctx context.Context, id, username string, now time.Time) (bool, error) {
	var one int
	err := r.db.QueryRowContext(ctx, `SELECT 1 FROM sessions WHERE id = ? AND username = ? AND revoked_at IS NULL AND expires_at > ?`, id, username, nanos(now)).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (r *sessionRepo) Revoke(ctx context.Context, id string, now time.Time) error {
	_, err := r.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, nanos(now), id)
	return err
}

func (r *sessionRepo) RevokeAllForUser(ctx context.Context, username string, now time.Time) error {
	_, err := r.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE username = ? AND revoked_at IS NULL`, nanos(now), username)
	return err
}

// LatestStepUpForUser returns acr/auth_time of username's highest-assurance live
// session, ok=false when no live session records a listed acr.
func (r *sessionRepo) LatestStepUpForUser(ctx context.Context, username string, acrLevels []string, now time.Time) (string, time.Time, bool, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT acr, auth_time FROM sessions WHERE username = ? AND revoked_at IS NULL AND expires_at > ?`, username, nanos(now))
	if err != nil {
		return "", time.Time{}, false, err
	}
	defer rows.Close()
	bestRank := -1
	acr, authTime := "", time.Time{}
	for rows.Next() {
		var a string
		var at int64
		if err := rows.Scan(&a, &at); err != nil {
			return "", time.Time{}, false, err
		}
		if n := oauth.ACRRank(acrLevels, a); n >= 0 && (n > bestRank || (n == bestRank && fromNanosOrZero(at).After(authTime))) {
			bestRank, acr, authTime = n, a, fromNanosOrZero(at)
		}
	}
	if err := rows.Err(); err != nil {
		return "", time.Time{}, false, err
	}
	return acr, authTime, bestRank >= 0, nil
}

// --- authorization codes ---

type authCodeRepo struct{ db execer }

func (r *authCodeRepo) Create(ctx context.Context, c oauth.AuthorizationCode) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, audience, grant_id, authorization_details, session_id, auth_time, acr, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.CodeHash, c.ClientID, c.UserID, c.RedirectURI, c.Scope,
		c.CodeChallenge, c.CodeChallengeMethod, c.Nonce, encodeAudience(c.Audience), c.GrantID, c.AuthorizationDetails, c.SessionID, nanosOrZero(c.AuthTime), c.ACR, nanos(c.ExpiresAt))
	return createErr(err)
}

// Consume is one UPDATE ... RETURNING statement: the row is flipped from
// unconsumed to consumed and read back atomically, so exactly one of any number
// of concurrent callers (in this or another process) gets the row.
func (r *authCodeRepo) Consume(ctx context.Context, codeHash string, now time.Time) (oauth.AuthorizationCode, error) {
	var (
		c         oauth.AuthorizationCode
		expires   int64
		authTimes int64
	)
	err := r.db.QueryRowContext(ctx, `UPDATE auth_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL RETURNING code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, audience, grant_id, authorization_details, session_id, auth_time, acr, expires_at`,
		nanos(now), codeHash).
		Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI, &c.Scope,
			&c.CodeChallenge, &c.CodeChallengeMethod, &c.Nonce, audienceScanner{&c.Audience}, &c.GrantID, &c.AuthorizationDetails, &c.SessionID, &authTimes, &c.ACR, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.AuthorizationCode{}, r.missOrConsumed(ctx, `SELECT 1 FROM auth_codes WHERE code_hash = ?`, codeHash)
	}
	if err != nil {
		return oauth.AuthorizationCode{}, err
	}
	c.ExpiresAt = fromNanos(expires)
	c.AuthTime = fromNanosOrZero(authTimes)
	return c, nil
}

// GetByHash reads the code without consuming it, so a replayed code can be
// tied back to its grant.
func (r *authCodeRepo) GetByHash(ctx context.Context, codeHash string) (oauth.AuthorizationCode, error) {
	var (
		c         oauth.AuthorizationCode
		expires   int64
		authTimes int64
	)
	err := r.db.QueryRowContext(ctx, `SELECT code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, audience, grant_id, authorization_details, session_id, auth_time, acr, expires_at FROM auth_codes WHERE code_hash = ?`, codeHash).
		Scan(&c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI, &c.Scope,
			&c.CodeChallenge, &c.CodeChallengeMethod, &c.Nonce, audienceScanner{&c.Audience}, &c.GrantID, &c.AuthorizationDetails, &c.SessionID, &authTimes, &c.ACR, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.AuthorizationCode{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.AuthorizationCode{}, err
	}
	c.ExpiresAt = fromNanos(expires)
	c.AuthTime = fromNanosOrZero(authTimes)
	return c, nil
}

// missOrConsumed explains a latch UPDATE that matched nothing: the row either
// never existed (ErrNotFound) or was already consumed (ErrAlreadyConsumed).
func (r *authCodeRepo) missOrConsumed(ctx context.Context, query, key string) error {
	return missOrConsumed(ctx, r.db, query, key)
}

func missOrConsumed(ctx context.Context, db execer, query, key string) error {
	var one int
	err := db.QueryRowContext(ctx, query, key).Scan(&one)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return oauth.ErrNotFound
	case err != nil:
		return err
	default:
		return oauth.ErrAlreadyConsumed
	}
}

// --- refresh tokens ---

type refreshRepo struct{ db execer }

func (r *refreshRepo) Create(ctx context.Context, t oauth.RefreshToken) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO refresh_tokens (token_hash, family_id, grant_id, client_id, user_id, scope, audience, dpop_jkt, authorization_details, expires_at, family_created_at, acr, auth_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.TokenHash, t.FamilyID, t.GrantID, t.ClientID, t.UserID, t.Scope, encodeAudience(t.Audience), t.DPoPJKT, t.AuthorizationDetails, nanos(t.ExpiresAt), nanosOrZero(t.FamilyCreatedAt), t.ACR, nanosOrZero(t.AuthTime))
	return createErr(err)
}

// GetByHash returns the token without consuming it, even when it has already
// been rotated or its family revoked. The caller decides how to interpret
// rotated or revoked state (a bound-and-scope check must see the original
// record).
func (r *refreshRepo) GetByHash(ctx context.Context, tokenHash string) (oauth.RefreshToken, error) {
	var (
		t                            oauth.RefreshToken
		expires, familyCreated, auth int64
	)
	err := r.db.QueryRowContext(ctx, `SELECT token_hash, family_id, grant_id, client_id, user_id, scope, audience, dpop_jkt, authorization_details, expires_at, family_created_at, acr, auth_time,
		rotated_at IS NOT NULL OR EXISTS (SELECT 1 FROM refresh_families f WHERE f.family_id = refresh_tokens.family_id)
		FROM refresh_tokens WHERE token_hash = ?`, tokenHash).
		Scan(&t.TokenHash, &t.FamilyID, &t.GrantID, &t.ClientID, &t.UserID, &t.Scope, audienceScanner{&t.Audience}, &t.DPoPJKT, &t.AuthorizationDetails, &expires, &familyCreated, &t.ACR, &auth, &t.Consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.RefreshToken{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.RefreshToken{}, err
	}
	t.ExpiresAt = fromNanos(expires)
	t.FamilyCreatedAt = fromNanosOrZero(familyCreated)
	t.AuthTime = fromNanosOrZero(auth)
	return t, nil
}

// familyLockClass namespaces the per-family advisory locks away from every
// other advisory lock this schema takes (the migration lock uses the one-key
// form, which is a different lock space).
const familyLockClass = 0x6f326672 // "o2fr"

// lockFamily takes a transaction-scoped advisory lock for one refresh family
// and holds it until the transaction commits or rolls back. Rotate and
// RevokeFamily both take it, which makes them mutually exclusive per family.
//
// Row-level conditions alone cannot do this under READ COMMITTED: Rotate's
// "family is not revoked" NOT EXISTS subquery reads the statement's snapshot,
// so it cannot see a RevokeFamily that has inserted its family row but not yet
// committed, and the UPDATE has no row in common with that insert to wait on.
// With the lock, a rotation that arrives during a revoke waits for the revoke
// to commit and then runs its UPDATE as a new statement with a fresh snapshot
// that sees the revoked family; a revoke that arrives during a rotation waits
// for the rotation to commit and then kills the (now rotated) family.
func lockFamily(ctx context.Context, db execer, familyID string) error {
	_, err := db.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?::int, hashtext(?))`, familyLockClass, familyID)
	return err
}

// inTx runs fn in a transaction. The refresh repository already inside a
// WithTx transaction joins it (the family lock then lasts until that outer
// transaction ends); one bound to the pool opens its own, so the lock spans the
// whole operation instead of a single autocommit statement.
func inTx(ctx context.Context, db execer, fn func(execer) error) error {
	b, ok := db.(txBeginner)
	if !ok {
		return fn(db)
	}
	tx, err := b.beginTx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = fn(rebindTx{tx}); err != nil {
		return err
	}
	return tx.Commit()
}

// Rotate latches the token and, in the same statement, requires its family not
// to be revoked, so a token inserted into an already-revoked family is dead on
// arrival. The per-family lock (see lockFamily) closes the window against a
// concurrent, not yet committed RevokeFamily. A family_id never changes, so it
// is safe to read it before taking the lock.
func (r *refreshRepo) Rotate(ctx context.Context, tokenHash string, now time.Time) (oauth.RefreshToken, error) {
	var familyID string
	err := r.db.QueryRowContext(ctx, `SELECT family_id FROM refresh_tokens WHERE token_hash = ?`, tokenHash).Scan(&familyID)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.RefreshToken{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.RefreshToken{}, err
	}
	var t oauth.RefreshToken
	err = inTx(ctx, r.db, func(db execer) error {
		if err := lockFamily(ctx, db, familyID); err != nil {
			return err
		}
		var expires, familyCreated, auth int64
		err := db.QueryRowContext(ctx,
			`UPDATE refresh_tokens SET rotated_at = ? WHERE token_hash = ? AND rotated_at IS NULL AND NOT EXISTS (SELECT 1 FROM refresh_families f WHERE f.family_id = refresh_tokens.family_id) RETURNING token_hash, family_id, grant_id, client_id, user_id, scope, audience, dpop_jkt, authorization_details, expires_at, family_created_at, acr, auth_time`,
			nanos(now), tokenHash).
			Scan(&t.TokenHash, &t.FamilyID, &t.GrantID, &t.ClientID, &t.UserID, &t.Scope, audienceScanner{&t.Audience}, &t.DPoPJKT, &t.AuthorizationDetails, &expires, &familyCreated, &t.ACR, &auth)
		if errors.Is(err, sql.ErrNoRows) {
			return missOrConsumed(ctx, db, `SELECT 1 FROM refresh_tokens WHERE token_hash = ?`, tokenHash)
		}
		if err != nil {
			return err
		}
		t.ExpiresAt = fromNanos(expires)
		t.FamilyCreatedAt = fromNanosOrZero(familyCreated)
		t.AuthTime = fromNanosOrZero(auth)
		return nil
	})
	if err != nil {
		return oauth.RefreshToken{}, err
	}
	return t, nil
}

// RevokeFamily records the family as revoked (which blocks every member,
// including tokens created later) and returns how many still-live members it
// newly killed. It holds the per-family lock (see lockFamily) across both
// statements, so a concurrent Rotate of the same family either completed
// before this call or observes the revoked family. Each statement is idempotent,
// so a failed call is repaired by repeating it.
func (r *refreshRepo) RevokeFamily(ctx context.Context, familyID string, now time.Time) (int, error) {
	var n int64
	err := inTx(ctx, r.db, func(db execer) error {
		if err := lockFamily(ctx, db, familyID); err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx,
			`INSERT INTO refresh_families (family_id, revoked_at) VALUES (?, ?) ON CONFLICT (family_id) DO NOTHING`,
			familyID, nanos(now)); err != nil {
			return err
		}
		res, err := db.ExecContext(ctx,
			`UPDATE refresh_tokens SET rotated_at = ? WHERE family_id = ? AND rotated_at IS NULL`,
			nanos(now), familyID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// --- access tokens ---

type accessTokenRepo struct{ db execer }

// Create inserts the token. The grant id links it to the authorization grant,
// so a replay of that grant's code can revoke it (RFC 9700 §2.1.1). A jti
// tombstone left by Revoke before issuance is completed in place and stays
// revoked, so a replay detected during issuance cannot leave a live token.
func (r *accessTokenRepo) Create(ctx context.Context, t oauth.AccessToken) error {
	if t.GrantID == "" {
		return r.insert(ctx, r.db, t)
	}
	// The per-grant lock makes this insert and a concurrent RevokeByGrant
	// mutually exclusive, so the insert either lands before the revocation's
	// UPDATE or sees its committed record and is dead on arrival.
	return inTx(ctx, r.db, func(db execer) error {
		if err := lockGrant(ctx, db, t.GrantID); err != nil {
			return err
		}
		return r.insert(ctx, db, t)
	})
}

// insert writes the token on the supplied handle. A token under an already
// revoked grant is dead on arrival (revoked_at copied from revoked_grants), and
// a jti tombstone left by an earlier Revoke is completed in place so a replay
// detected during issuance cannot leave a live token. An empty grant id never
// matches the table; any other existing jti is ErrConflict.
func (r *accessTokenRepo) insert(ctx context.Context, db execer, t oauth.AccessToken) error {
	res, err := db.ExecContext(ctx,
		`INSERT INTO access_tokens (jti, grant_id, client_id, user_id, scope, issued_at, expires_at, revoked_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, (SELECT revoked_at FROM revoked_grants WHERE grant_id = $8))
		 ON CONFLICT (jti) DO UPDATE SET grant_id = excluded.grant_id, client_id = excluded.client_id,
		   user_id = excluded.user_id, scope = excluded.scope,
		   issued_at = excluded.issued_at, expires_at = excluded.expires_at,
		   revoked_at = COALESCE(access_tokens.revoked_at, excluded.revoked_at)
		 WHERE access_tokens.client_id = '' AND access_tokens.revoked_at IS NOT NULL`,
		t.JTI, t.GrantID, t.ClientID, t.UserID, t.Scope, nanos(t.IssuedAt), nanos(t.ExpiresAt), t.GrantID)
	if err != nil {
		return createErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return oauth.ErrConflict
	}
	return nil
}

// grantLockClass namespaces the per-grant advisory locks (see familyLockClass).
const grantLockClass = 0x6f326772 // "o2gr"

// lockGrant takes a transaction-scoped advisory lock for one grant. Creating an
// access token and revoking the grant both take it: row conditions alone cannot
// order them under READ COMMITTED, because the revocation's UPDATE cannot see an
// uncommitted insert and the insert cannot see an uncommitted revocation record.
func lockGrant(ctx context.Context, db execer, grantID string) error {
	_, err := db.ExecContext(ctx, `SELECT pg_advisory_xact_lock(?::int, hashtext(?))`, grantLockClass, grantID)
	return err
}

func (r *accessTokenRepo) GetByJTI(ctx context.Context, jti string) (oauth.AccessToken, error) {
	var (
		t               oauth.AccessToken
		issued, expires int64
		revoked         sql.NullInt64
	)
	err := r.db.QueryRowContext(ctx,
		`SELECT jti, grant_id, client_id, user_id, scope, issued_at, expires_at, revoked_at
		 FROM access_tokens WHERE jti = ?`, jti).
		Scan(&t.JTI, &t.GrantID, &t.ClientID, &t.UserID, &t.Scope, &issued, &expires, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.AccessToken{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.AccessToken{}, err
	}
	t.IssuedAt = fromNanos(issued)
	t.ExpiresAt = fromNanos(expires)
	if revoked.Valid {
		t.RevokedAt = fromNanos(revoked.Int64)
	}
	return t, nil
}

// Revoke sets revoked_at eagerly and reports whether the token was active. It
// is idempotent: revoking an unknown or already-revoked token is not an error.
// Revoking a jti that has no row yet records a revocation tombstone (empty
// client_id) that a later Create completes while keeping it revoked, so
// revoking a grant cannot lose a race against the issuance of its token. The
// update/insert/update sequence closes the window where Create lands between
// the first update and the tombstone insert.
func (r *accessTokenRepo) Revoke(ctx context.Context, jti string, now time.Time) (bool, error) {
	const upd = `UPDATE access_tokens SET revoked_at = ? WHERE jti = ? AND revoked_at IS NULL`
	res, err := r.db.ExecContext(ctx, upd, nanos(now), jti)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	res, err = r.db.ExecContext(ctx,
		`INSERT INTO access_tokens (jti, client_id, user_id, scope, issued_at, expires_at, revoked_at)
		 VALUES (?, '', '', '', ?, ?, ?) ON CONFLICT (jti) DO NOTHING`,
		jti, nanos(now), nanos(now), nanos(now))
	if err != nil {
		return false, err
	}
	if n, err = res.RowsAffected(); err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil // tombstone recorded; nothing was active
	}
	// A row appeared concurrently: revoke it.
	res, err = r.db.ExecContext(ctx, upd, nanos(now), jti)
	if err != nil {
		return false, err
	}
	if n, err = res.RowsAffected(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// RevokeByGrant revokes every still-active access token of the grant in one
// UPDATE, so it is atomic and idempotent and two concurrent calls both end with
// the grant dead. An empty grantID matches nothing: ” marks unlinked legacy
// rows, never a wildcard.
func (r *accessTokenRepo) RevokeByGrant(ctx context.Context, grantID string, now time.Time) (int, error) {
	if grantID == "" {
		return 0, nil
	}
	var n int64
	err := inTx(ctx, r.db, func(db execer) error {
		if err := lockGrant(ctx, db, grantID); err != nil {
			return err
		}
		// Record the revocation first so a token created later under this
		// grant is dead on arrival (see insert).
		if _, err := db.ExecContext(ctx,
			`INSERT INTO revoked_grants (grant_id, revoked_at) VALUES (?, ?) ON CONFLICT (grant_id) DO NOTHING`,
			grantID, nanos(now)); err != nil {
			return err
		}
		res, err := db.ExecContext(ctx,
			`UPDATE access_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL`,
			nanos(now), grantID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// RevokeByClient kills every refresh token of a client by revoking each of
// its families, including tokens created later in those families.
func (r *refreshRepo) RevokeByClient(ctx context.Context, clientID string, now time.Time) (int, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT family_id FROM refresh_tokens WHERE client_id = ?`, clientID)
	if err != nil {
		return 0, err
	}
	var families []string
	for rows.Next() {
		var f string
		if err := rows.Scan(&f); err != nil {
			_ = rows.Close()
			return 0, err
		}
		families = append(families, f)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	total := 0
	for _, f := range families {
		n, err := r.RevokeFamily(ctx, f, now)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// RevokeByClient revokes every access token already issued to clientID and
// marks its grants revoked so later tokens under those grants are dead on
// arrival.
func (r *accessTokenRepo) RevokeByClient(ctx context.Context, clientID string, now time.Time) (int, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT grant_id FROM access_tokens WHERE client_id = ? AND grant_id <> ''`, clientID)
	if err != nil {
		return 0, err
	}
	var grants []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			_ = rows.Close()
			return 0, err
		}
		grants = append(grants, g)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	var n int64
	err = inTx(ctx, r.db, func(db execer) error {
		for _, g := range grants {
			if err := lockGrant(ctx, db, g); err != nil {
				return err
			}
			if _, err := db.ExecContext(ctx,
				`INSERT INTO revoked_grants (grant_id, revoked_at) VALUES (?, ?) ON CONFLICT (grant_id) DO NOTHING`,
				g, nanos(now)); err != nil {
				return err
			}
		}
		res, err := db.ExecContext(ctx,
			`UPDATE access_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL`,
			nanos(now), clientID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return 0, err
	}
	return int(n), nil
}
