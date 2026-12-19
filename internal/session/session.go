// Package session holds the resource owner's login across the authorization
// request round trips. The cookie is an HMAC-SHA256-signed value keyed by
// OAUTH2_SESSION_SECRET that names a server-side session record: a valid
// signature is necessary but not sufficient, because the record must also be
// live (not expired, not revoked) in the store. The cookie carries no OAuth
// state (codes, PKCE challenges and redirect URIs live only in the
// authorization request and the one-time code row).
package session

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// CookieName is the session cookie. The __Host- prefix makes browsers require
// Secure, Path=/ and no Domain, so it cannot be set by a sibling subdomain.
// Without Secure (development over http) browsers reject that prefix, so the
// unprefixed name is used then.
const (
	cookieNameSecure = "__Host-oauth2_session"
	cookieNameDev    = "oauth2_session"
)

// TTL is how long a login stays valid.
const TTL = 8 * time.Hour

const minKeyLen = 32

var b64 = base64.RawURLEncoding

// Manager issues and verifies session cookies.
type Manager struct {
	key    []byte
	clock  oauth.Clock
	secure bool
	store  oauth.SessionRepository
}

// Info is a verified, live session.
type Info struct {
	// Username is the resource owner the session was issued to.
	Username string
	// Credential is the credential fingerprint recorded at login. Compare it
	// with CredentialCurrent against the user's present password hash.
	Credential string
	// PublicID is the public OIDC sid. It is a separate random value, never
	// the cookie secret or a hash of it.
	PublicID string
	// RecordID is the stored session id (a hash of the cookie), used only
	// server-side to bind issued tokens to this login.
	RecordID string
	// ClientIDs are the clients that have received tokens under this session.
	ClientIDs []string
	// AuthTime is the moment the resource owner authenticated at login, from
	// the server-side session record. The zero value means unknown (a record
	// that predates auth-time tracking).
	AuthTime time.Time
	// ACR is the authentication context class reference the resource owner
	// authenticated at (RFC 9470 §2), from the server-side session record.
	// Empty means none was selected (or a record that predates ACR tracking).
	ACR string
}

// New returns a Manager. The key must be at least 32 bytes. The store holds
// the server-side session records.
func New(key []byte, clock oauth.Clock, secure bool, store oauth.SessionRepository) (*Manager, error) {
	if len(key) < minKeyLen {
		return nil, errors.New("session: key must be at least 32 bytes")
	}
	if clock == nil {
		return nil, errors.New("session: clock is required")
	}
	if store == nil {
		return nil, errors.New("session: store is required")
	}
	return &Manager{key: append([]byte(nil), key...), clock: clock, secure: secure, store: store}, nil
}

// Secure reports whether cookies are issued with the Secure attribute.
func (m *Manager) Secure() bool { return m.secure }

func (m *Manager) name() string {
	if m.secure {
		return cookieNameSecure
	}
	return cookieNameDev
}

func (m *Manager) sign(payload string) string {
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(payload))
	return b64.EncodeToString(mac.Sum(nil))
}

// credentialTag is a keyed fingerprint of a password hash. It lets a session
// notice that the credential it was issued under has since changed.
func (m *Manager) credentialTag(passwordHash string) string {
	return m.sign("credential|" + passwordHash)
}

// CSRFToken returns an anti-forgery token bound to username and to the
// purpose string (which the caller builds from whatever the protected form
// submits, for example the client and scope being approved). A page on another
// origin cannot read it, so it cannot forge the POST that carries it.
func (m *Manager) CSRFToken(username, purpose string) string {
	return m.sign("csrf|" + username + "|" + purpose)
}

// VerifyCSRF reports whether token is the CSRFToken for username and purpose.
func (m *Manager) VerifyCSRF(username, purpose, token string) bool {
	return token != "" && hmac.Equal([]byte(token), []byte(m.CSRFToken(username, purpose)))
}

// CredentialCurrent reports whether the session was issued under the given
// (current) password hash. A password change makes it false for every session
// issued before the change.
func (m *Manager) CredentialCurrent(info Info, passwordHash string) bool {
	return hmac.Equal([]byte(info.Credential), []byte(m.credentialTag(passwordHash)))
}

// reauthTTL bounds how long a re-authentication demand stays honourable. The
// demand is minted when the authorization endpoint sends the browser to log in
// and consumed on the very next authorization request, so this window only has
// to cover that round trip. It exists so a replayed (or captured) demand
// cannot fast-track a session from a later, unrelated login: outside the window
// the ordinary max_age elapsed check is enforced.
const reauthTTL = 15 * time.Minute

// ReauthProof returns a signed, opaque, single-purpose re-authentication
// demand for the exact authorization request identified by requestID. The
// payload signs a fresh random nonce (never a clock value) together with the
// request fingerprint, so two distinct authorization requests always receive
// distinct proofs and a proof minted for one request cannot be replayed
// against another. The authorization endpoint places it in the login return
// query; the login handler verifies the proof (including its bound
// fingerprint) and replaces it with a ReauthBinding bound to the exact session
// the successful login just created and to that same fingerprint. A
// minted-here-but-never-bound proof verifies only as a demand, never as
// evidence that any login happened.
func (m *Manager) ReauthProof(requestID string) string {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		// rand.Read can only fail on a broken CSPRNG; there is no token
		// without entropy. Callers treat an unparseable token as invalid.
		return ""
	}
	encoded := b64.EncodeToString(nonce)
	payload := b64.EncodeToString([]byte("v1|" + encoded + "|" + requestID + "|" + strconv.FormatInt(m.clock.Now().Unix(), 10)))
	return payload + "." + m.sign("reauth|"+payload)
}

// ParseReauthProof verifies a ReauthProof token's signature, nonce, bound
// request fingerprint and expiry and returns its nonce and the requestID it
// was minted for, or false when it is absent, malformed, forged or older than
// reauthTTL. The login handler uses the returned nonce to mint the ReauthBinding
// and the returned requestID (never a fingerprint recomputed from the posted
// query) to bind that login to the exact request the demand named.
func (m *Manager) ParseReauthProof(token string) (nonce, requestID string, ok bool) {
	if token == "" {
		return "", "", false
	}
	payload, mac, ok := strings.Cut(token, ".")
	if !ok || payload == "" || mac == "" {
		return "", "", false
	}
	if !hmac.Equal([]byte(mac), []byte(m.sign("reauth|"+payload))) {
		return "", "", false
	}
	raw, err := b64.DecodeString(payload)
	if err != nil {
		return "", "", false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 4 || parts[0] != "v1" || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	minted, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || minted < 0 {
		return "", "", false
	}
	if elapsed := m.clock.Now().Unix() - minted; elapsed < 0 || elapsed >= int64(reauthTTL/time.Second) {
		return "", "", false
	}
	if _, err := b64.DecodeString(parts[1]); err != nil || len(parts[1]) != b64.EncodedLen(16) {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// ReauthBinding seals a successful login onto a specific re-authentication
// demand and a specific authorization request: it records that the session
// identified by recordID (authenticated at authTime) satisfied the demand
// carried by nonce, for the request identified by requestID, and was minted
// now. The login handler mints it immediately after Issue and swaps it in for
// the demand in the return query, so the post-login authorization request can
// recognise the exact login it just demanded and no other.
func (m *Manager) ReauthBinding(nonce string, info Info, requestID string) string {
	payload := b64.EncodeToString([]byte("b1|" + nonce + "|" + info.RecordID + "|" + info.AuthTime.UTC().Format(time.RFC3339Nano) + "|" + requestID + "|" + strconv.FormatInt(m.clock.Now().Unix(), 10)))
	return payload + "." + m.sign("reauthbind|"+payload)
}

// VerifyReauthBinding reports whether token is a ReauthBinding whose recorded
// session exactly matches info (same record id and the very auth time that
// login was issued with), whose demand was minted for exactly requestID, and
// whose demand is still within reauthTTL. It is the proof that a specific,
// successful login satisfied a specific demand for a specific request — never
// merely that some session was created after some instant. The mint time is
// enforced against the clock so a binding cannot be replayed hours later to
// fast-track a stale session past a max_age re-authentication demand.
func (m *Manager) VerifyReauthBinding(token string, info Info, requestID string) bool {
	if token == "" {
		return false
	}
	payload, mac, ok := strings.Cut(token, ".")
	if !ok || payload == "" || mac == "" {
		return false
	}
	if !hmac.Equal([]byte(mac), []byte(m.sign("reauthbind|"+payload))) {
		return false
	}
	raw, err := b64.DecodeString(payload)
	if err != nil {
		return false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 6 || parts[0] != "b1" || parts[1] == "" || parts[2] == "" || parts[3] == "" || parts[4] == "" || parts[5] == "" {
		return false
	}
	if parts[2] != info.RecordID {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, parts[3])
	if err != nil || !at.Equal(info.AuthTime) {
		return false
	}
	if !hmac.Equal([]byte(parts[4]), []byte(requestID)) {
		return false
	}
	minted, err := strconv.ParseInt(parts[5], 10, 64)
	if err != nil || minted < 0 {
		return false
	}
	if elapsed := m.clock.Now().Unix() - minted; elapsed < 0 || elapsed >= int64(reauthTTL/time.Second) {
		return false
	}
	return true
}

// ReauthDemandHash returns the single-use key a ReauthProof demand is consumed
// under at login submission so the same demand nonce can mint at most one
// ReauthBinding.
func (m *Manager) ReauthDemandHash(nonce string) string {
	sum := sha256.Sum256([]byte("reauthdemand|" + nonce))
	return b64.EncodeToString(sum[:])
}

// ReauthBindingHash returns the single-use key a verified ReauthBinding is
// consumed under: a domain-separated hash of the stable demand nonce carried
// inside the binding (never the timestamped binding string), so repeating a
// login or replaying any binding derived from the same demand maps to the exact
// same single-use key.
func (m *Manager) ReauthBindingHash(token string) string {
	if payload, mac, ok := strings.Cut(token, "."); ok && payload != "" && mac != "" && hmac.Equal([]byte(mac), []byte(m.sign("reauthbind|"+payload))) {
		if raw, err := b64.DecodeString(payload); err == nil {
			parts := strings.Split(string(raw), "|")
			if len(parts) == 6 && parts[0] == "b1" && parts[1] != "" {
				sum := sha256.Sum256([]byte("reauthbind|" + parts[1]))
				return b64.EncodeToString(sum[:])
			}
		}
	}
	sum := sha256.Sum256([]byte("reauthbind-raw|" + token))
	return b64.EncodeToString(sum[:])
}

// ReauthTTL is how long a re-authentication demand/binding stays honourable
// before the ordinary max_age elapsed check is enforced again. It is exported
// so the code-issuance path can bound the single-use binding to the same
// window.
func ReauthTTL() time.Duration { return reauthTTL }

// consentTTL bounds the consent demand/binding round trip: the demand is
// minted when the authorize endpoint sends the browser to the approval page
// and consumed on the very next post-approval authorization request. It is the
// same window as reauthTTL, since both only have to cover one browser round
// trip.
const consentTTL = reauthTTL

// ConsentProof returns a signed, opaque, single-purpose consent-completion
// demand for the exact authorization request identified by requestID. It
// mirrors ReauthProof: the payload signs a fresh nonce together with the
// request fingerprint, so a demand minted for one request cannot be replayed
// against another. The authorize endpoint places it in the carried consent
// return query (the internal _consent parameter); the consent submit handler
// verifies it and replaces it with a ConsentBinding bound to the exact request
// and to the session that approved it. A minted-but-never-bound proof verifies
// only as a demand, never as evidence that any consent happened.
func (m *Manager) ConsentProof(requestID string) string {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return ""
	}
	encoded := b64.EncodeToString(nonce)
	payload := b64.EncodeToString([]byte("c1|" + encoded + "|" + requestID + "|" + strconv.FormatInt(m.clock.Now().Unix(), 10)))
	return payload + "." + m.sign("consent|"+payload)
}

// ParseConsentProof verifies a ConsentProof token's signature, nonce, bound
// request fingerprint and expiry, returning its nonce and requestID or false
// when it is absent, malformed, forged or older than consentTTL.
func (m *Manager) ParseConsentProof(token string) (nonce, requestID string, ok bool) {
	if token == "" {
		return "", "", false
	}
	payload, mac, ok := strings.Cut(token, ".")
	if !ok || payload == "" || mac == "" {
		return "", "", false
	}
	if !hmac.Equal([]byte(mac), []byte(m.sign("consent|"+payload))) {
		return "", "", false
	}
	raw, err := b64.DecodeString(payload)
	if err != nil {
		return "", "", false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 4 || parts[0] != "c1" || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	minted, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || minted < 0 {
		return "", "", false
	}
	if elapsed := m.clock.Now().Unix() - minted; elapsed < 0 || elapsed >= int64(consentTTL/time.Second) {
		return "", "", false
	}
	if _, err := b64.DecodeString(parts[1]); err != nil || len(parts[1]) != b64.EncodedLen(16) {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// ConsentBinding seals a successful consent decision onto a specific consent
// demand and a specific authorization request, recording that the session
// identified by recordID approved the request identified by requestID. The
// consent submit handler mints it immediately after RecordApproval and swaps
// it in for the demand in the return query, so the post-approval authorize can
// recognize the exact consent it just demanded and no other.
func (m *Manager) ConsentBinding(nonce, recordID, requestID string) string {
	payload := b64.EncodeToString([]byte("d1|" + nonce + "|" + recordID + "|" + requestID + "|" + strconv.FormatInt(m.clock.Now().Unix(), 10)))
	return payload + "." + m.sign("consentbind|"+payload)
}

// VerifyConsentBinding reports whether token is a ConsentBinding whose demand
// was minted for exactly requestID, whose recorded session exactly matches
// recordID, and whose demand is still within consentTTL. It is server-verifiable
// proof that a specific session completed a specific consent for a specific
// request — never merely that any user submitted any form.
func (m *Manager) VerifyConsentBinding(token, recordID, requestID string) bool {
	if token == "" {
		return false
	}
	payload, mac, ok := strings.Cut(token, ".")
	if !ok || payload == "" || mac == "" {
		return false
	}
	if !hmac.Equal([]byte(mac), []byte(m.sign("consentbind|"+payload))) {
		return false
	}
	raw, err := b64.DecodeString(payload)
	if err != nil {
		return false
	}
	parts := strings.Split(string(raw), "|")
	if len(parts) != 5 || parts[0] != "d1" || parts[1] == "" || parts[2] == "" || parts[3] == "" || parts[4] == "" {
		return false
	}
	if parts[2] != recordID {
		return false
	}
	if !hmac.Equal([]byte(parts[3]), []byte(requestID)) {
		return false
	}
	minted, err := strconv.ParseInt(parts[4], 10, 64)
	if err != nil || minted < 0 {
		return false
	}
	if elapsed := m.clock.Now().Unix() - minted; elapsed < 0 || elapsed >= int64(consentTTL/time.Second) {
		return false
	}
	return true
}

// ConsentDemandHash returns the single-use key a ConsentProof demand is
// consumed under at consent submission so repeating an approval POST with the
// same form cannot mint a second ConsentBinding (even at a later timestamp).
func (m *Manager) ConsentDemandHash(nonce string) string {
	sum := sha256.Sum256([]byte("consentdemand|" + nonce))
	return b64.EncodeToString(sum[:])
}

// ConsentBindingHash returns the single-use key a verified ConsentBinding is
// consumed under: a domain-separated hash of the stable demand nonce carried
// inside the binding (never the timestamped binding string), so a replayed
// continuation or a second binding derived from the same demand always maps to
// the exact same single-use key.
func (m *Manager) ConsentBindingHash(token string) string {
	if payload, mac, ok := strings.Cut(token, "."); ok && payload != "" && mac != "" && hmac.Equal([]byte(mac), []byte(m.sign("consentbind|"+payload))) {
		if raw, err := b64.DecodeString(payload); err == nil {
			parts := strings.Split(string(raw), "|")
			if len(parts) == 5 && parts[0] == "d1" && parts[1] != "" {
				sum := sha256.Sum256([]byte("consentbind|" + parts[1]))
				return b64.EncodeToString(sum[:])
			}
		}
	}
	sum := sha256.Sum256([]byte("consentbind-raw|" + token))
	return b64.EncodeToString(sum[:])
}

// ReturnToken seals a post-login return query into a short-lived opaque token
// that the login form can echo back without the runner ever posting the query
// itself. It is minted when the authorize endpoint sends the browser to log in
// and consumed by the login submit; the payload is the canonical, already
// sanitized authorization query, so it is not user input that can steer a
// redirect off-site (the login handler redirects to the fixed /oauth/authorize
// path regardless).
func (m *Manager) ReturnToken(returnQuery string) string {
	payload := b64.EncodeToString([]byte(strconv.FormatInt(m.clock.Now().Unix(), 10) + "|" + returnQuery))
	return payload + "." + m.sign("return|"+payload)
}

// VerifyReturnToken validates a ReturnToken and returns its payload, or false
// when the token is absent, malformed, forged or older than reauthTTL (the
// token carries a mint time, so an old sealed return query is refused the same
// short window as the browser cookie that delivered it).
func (m *Manager) VerifyReturnToken(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	payload, mac, ok := strings.Cut(token, ".")
	if !ok || payload == "" || mac == "" {
		return "", false
	}
	if !hmac.Equal([]byte(mac), []byte(m.sign("return|"+payload))) {
		return "", false
	}
	raw, err := b64.DecodeString(payload)
	if err != nil {
		return "", false
	}
	s := string(raw)
	minted, body, ok := strings.Cut(s, "|")
	if !ok {
		return "", false
	}
	sec, err := strconv.ParseInt(minted, 10, 64)
	if err != nil || sec < 0 {
		return "", false
	}
	if elapsed := m.clock.Now().Unix() - sec; elapsed < 0 || elapsed >= int64(reauthTTL/time.Second) {
		return "", false
	}
	return body, true
}

// recordID is the stored form of a session identifier: only a hash is kept,
// so a database read does not yield usable cookies.
func recordID(sid string) string {
	sum := sha256.Sum256([]byte(sid))
	return b64.EncodeToString(sum[:])
}

// Issue records a new session for username and sets its cookie. passwordHash
// is the user's current password hash and binds the session to that credential.
// It returns the Info of the session it just created so a caller (the login
// handler) can bind a re-authentication to this exact login without a second
// store round trip.
func (m *Manager) Issue(ctx context.Context, w http.ResponseWriter, username, passwordHash string) (Info, error) {
	return m.IssueWithACR(ctx, w, username, passwordHash, "")
}

// IssueWithACR records a new session for username at authentication context
// class reference acr, setting its cookie. It behaves exactly like Issue but
// also persists the chosen acr (empty means none). acr is trusted only in
// conformance mode: the login handler validates it against the seeded user's
// acr_levels before calling this, so an untrusted production form can never
// select one.
func (m *Manager) IssueWithACR(ctx context.Context, w http.ResponseWriter, username, passwordHash, acr string) (Info, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Info{}, err
	}
	sid := b64.EncodeToString(raw)
	// The public sid is a separate 256-bit random value: it is not carried in
	// the cookie, and it cannot be derived from the cookie secret.
	pub := make([]byte, 32)
	if _, err := rand.Read(pub); err != nil {
		return Info{}, err
	}
	publicID := b64.EncodeToString(pub)
	now := m.clock.Now()
	exp := now.Add(TTL)
	rec := oauth.Session{ID: recordID(sid), PublicID: publicID, Username: username, ExpiresAt: exp, AuthTime: now, ACR: acr}
	if err := m.store.Create(ctx, rec); err != nil {
		return Info{}, err
	}
	// username is last because it may itself contain the separator.
	payload := b64.EncodeToString([]byte(strconv.FormatInt(exp.Unix(), 10) + "|" + sid + "|" + m.credentialTag(passwordHash) + "|" + username))
	http.SetCookie(w, m.cookie(payload+"."+m.sign(payload), exp, 0))
	return Info{Username: username, Credential: m.credentialTag(passwordHash), PublicID: publicID, RecordID: rec.ID, AuthTime: now, ACR: acr}, nil
}

// cookie builds the session cookie. Issue and End both use it so that a clear
// always repeats the attributes used to set the cookie. Secure follows the
// deployment (m.secure is false only for plain-HTTP conformance runs).
func (m *Manager) cookie(value string, expires time.Time, maxAge int) *http.Cookie {
	// #nosec G124 -- Secure follows the deployment (Manager.secure).
	var c http.Cookie
	c.Name = m.name()
	c.Value = value
	c.Path = "/"
	c.MaxAge = maxAge
	c.Expires = expires
	c.HttpOnly = true
	c.Secure = m.secure
	c.SameSite = http.SameSiteLaxMode
	return &c
}

// parsed is a cookie whose signature verified.
type parsed struct {
	sid, credential, username string
	exp                       time.Time
}

// parse verifies the signature and shape of the request's cookie. It does not
// consult the store or the clock.
func (m *Manager) parse(r *http.Request) (parsed, bool) {
	c, err := r.Cookie(m.name())
	if err != nil {
		return parsed{}, false
	}
	payload, mac, ok := strings.Cut(c.Value, ".")
	if !ok || payload == "" || mac == "" {
		return parsed{}, false
	}
	if !hmac.Equal([]byte(mac), []byte(m.sign(payload))) {
		return parsed{}, false
	}
	raw, err := b64.DecodeString(payload)
	if err != nil {
		return parsed{}, false
	}
	parts := strings.SplitN(string(raw), "|", 4)
	if len(parts) != 4 || parts[1] == "" || parts[3] == "" {
		return parsed{}, false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return parsed{}, false
	}
	return parsed{sid: parts[1], credential: parts[2], username: parts[3], exp: time.Unix(exp, 0)}, true
}

// Lookup returns the live session of the request, or false when the cookie is
// absent, malformed, forged, expired, revoked or unknown to the store. A store
// failure also yields false: the session is not honoured unless the server
// confirms it.
func (m *Manager) Lookup(r *http.Request) (Info, bool) {
	p, ok := m.parse(r)
	if !ok || !m.clock.Now().Before(p.exp) {
		return Info{}, false
	}
	live, err := m.store.Active(r.Context(), recordID(p.sid), p.username, m.clock.Now())
	if err != nil || !live {
		return Info{}, false
	}
	rec, err := m.store.Get(r.Context(), recordID(p.sid))
	if err != nil {
		return Info{}, false
	}
	return Info{Username: p.username, Credential: p.credential, PublicID: rec.PublicID, RecordID: rec.ID, ClientIDs: rec.ClientIDs, AuthTime: rec.AuthTime, ACR: rec.ACR}, true
}

// RecordClient notes that clientID received tokens in the request's live
// session. It is idempotent; a request without a live session is rejected.
// The store check matters because a copied signed cookie outlives End and
// RevokeAllForUser: revocation keeps the row, so existence alone is not liveness.
func (m *Manager) RecordClient(ctx context.Context, r *http.Request, clientID string) error {
	p, ok := m.parse(r)
	if !ok || !m.clock.Now().Before(p.exp) {
		return errors.New("session: no live session")
	}
	now := m.clock.Now()
	id := recordID(p.sid)
	live, err := m.store.Active(ctx, id, p.username, now)
	if err != nil {
		return err
	}
	if !live {
		return errors.New("session: no live session")
	}
	return m.store.RecordClient(ctx, id, clientID, now)
}

// Username returns the logged-in user of the request, or false when there is
// no live session (see Lookup).
func (m *Manager) Username(r *http.Request) (string, bool) {
	info, ok := m.Lookup(r)
	return info.Username, ok
}

// End revokes the request's session in the store and instructs the browser to
// drop the cookie. The clearing cookie repeats the attributes used to set it
// (name, Path, Secure); a mismatched clear is ignored by browsers. The cookie
// is cleared even when the request carries no valid session or the store
// fails; the store error is returned so the caller can report it.
func (m *Manager) End(w http.ResponseWriter, r *http.Request) error {
	var err error
	if p, ok := m.parse(r); ok {
		err = m.store.Revoke(r.Context(), recordID(p.sid), m.clock.Now())
	}
	http.SetCookie(w, m.cookie("", time.Unix(0, 0), -1))
	return err
}

// RevokeAllForUser ends every live session of username, for example after a
// password change.
func (m *Manager) RevokeAllForUser(ctx context.Context, username string) error {
	return m.store.RevokeAllForUser(ctx, username, m.clock.Now())
}

// FormTokenTTL is how long an issued form token stays valid.
const FormTokenTTL = 15 * time.Minute

// formMAC binds a form token to the session cookie, a purpose label and the
// token's nonce and expiry. The "form|" prefix keeps these MACs distinct from
// the cookie signature.
func (m *Manager) formMAC(cookieValue, purpose, nonce, exp string) string {
	return m.sign("form|" + cookieValue + "|" + purpose + "|" + nonce + "|" + exp)
}

// FormToken returns an anti-forgery token for a state-changing form, bound to
// the caller's current session cookie and to purpose (for example the exact
// authorization being decided). ok is false when there is no valid session.
func (m *Manager) FormToken(r *http.Request, purpose string) (string, bool) {
	c, err := r.Cookie(m.name())
	if err != nil {
		return "", false
	}
	if _, ok := m.Username(r); !ok {
		return "", false
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", false
	}
	nonce := b64.EncodeToString(raw)
	exp := strconv.FormatInt(m.clock.Now().Add(FormTokenTTL).Unix(), 10)
	return nonce + "." + exp + "." + m.formMAC(c.Value, purpose, nonce, exp), true
}

// VerifyFormToken reports whether token was issued by FormToken for this
// request's session and purpose and has not expired.
func (m *Manager) VerifyFormToken(r *http.Request, purpose, token string) bool {
	c, err := r.Cookie(m.name())
	if err != nil {
		return false
	}
	if _, ok := m.Username(r); !ok {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	nonce, exp, mac := parts[0], parts[1], parts[2]
	if !hmac.Equal([]byte(mac), []byte(m.formMAC(c.Value, purpose, nonce, exp))) {
		return false
	}
	expUnix, err := strconv.ParseInt(exp, 10, 64)
	return err == nil && m.clock.Now().Before(time.Unix(expUnix, 0))
}
