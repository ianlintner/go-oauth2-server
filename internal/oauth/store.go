package oauth

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Sentinel storage errors. Adapters must return these (possibly wrapped) so
// callers and the shared contract suite are adapter-independent.
var (
	// ErrNotFound means the requested record does not exist.
	ErrNotFound = errors.New("storage: not found")
	// ErrConflict means a uniqueness constraint was violated.
	ErrConflict = errors.New("storage: conflict")
	// ErrAlreadyConsumed means a single-use record was already consumed (an
	// authorization code redeemed, a refresh token rotated or revoked). The
	// caller treats it as replay.
	ErrAlreadyConsumed = errors.New("storage: already consumed")
)

// MethodPrivateKeyJWT is RFC 7523 §2.2 client authentication. It lives here
// so registration validators in every layer can name it without importing
// authcode or jwtassert.
const (
	MethodPrivateKeyJWT   = "private_key_jwt"
	MethodClientSecretJWT = "client_secret_jwt"
)

// MethodTLSClientAuth is the RFC 8705 §2.1 PKI mutual-TLS client
// authentication method: the client presents a certificate that chains to the
// configured CA and whose subject matches its registered TLSClientAuthSubjectDN.
const MethodTLSClientAuth = "tls_client_auth"

// Client is a registered OAuth client. SecretHash is a password hash, never a
// plaintext secret; it is empty for public clients.
type Client struct {
	ID         string
	Name       string
	SecretHash string
	// RegistrationTokenHash is the SHA-256 digest (hex) of the RFC 7592
	// registration_access_token minted at dynamic registration. Empty for
	// seeded/static clients: those are not manageable through RFC 7592.
	RegistrationTokenHash string
	// ClientSecretJWT is the raw secret used as the HMAC key to verify
	// client_secret_jwt assertions (RFC 7523 §2.2). It is populated only for
	// clients registered with that method, is never returned by an API, and is
	// never accepted for client_secret_basic/post. Argon2id SecretHash remains
	// the verifier for password-based methods.
	ClientSecretJWT string
	AuthMethod      string // none | client_secret_basic | client_secret_post | private_key_jwt | client_secret_jwt
	Public          bool
	RedirectURIs    []string
	Scopes          []string
	GrantTypes      []string
	// Resources are the resource indicators (RFC 8707) the client may request
	// as the audience of an access token. The issuer itself is always
	// permitted and need not be listed.
	Resources []string
	// AllowedActors lists the client IDs permitted to act for, or exchange
	// tokens issued to, this client under RFC 8693 token exchange. Empty means
	// no other client may.
	AllowedActors []string
	// JWKS is an inline public JWK set (RFC 7517) and JWKSURI is its remote
	// counterpart. Exactly one is used by private_key_jwt authentication.
	// Private JWK members are rejected at registration.
	JWKS    string
	JWKSURI string
	// RequireSignedRequestObject is the RFC 9101 §10.5 client metadata: every
	// authorization request of this client must use a signed request object
	// (by value, or pushed through PAR).
	RequireSignedRequestObject bool
	// TLSClientAuthSubjectDN is the RFC 8705 §2.1.2 tls_client_auth_subject_dn
	// registration metadata: the RFC 4514 distinguished name the client's
	// certificate subject must equal. Required for, and only valid with, the
	// tls_client_auth method.
	TLSClientAuthSubjectDN string
	// TLSClientCertificateBoundAccessTokens is the RFC 8705 §3.4
	// tls_client_certificate_bound_access_tokens metadata: access tokens
	// issued to this client carry cnf.x5t#S256 of its client certificate.
	TLSClientCertificateBoundAccessTokens bool
	// PostLogoutRedirectURIs is the OIDC RP-Initiated Logout §2
	// post_logout_redirect_uris metadata: exact URIs an RP may ask to be
	// redirected to after logout.
	PostLogoutRedirectURIs []string
	// FrontchannelLogoutURI and FrontchannelLogoutSessionRequired are the
	// OIDC Front-Channel Logout §2 registration metadata. The latter asks the
	// OP to include the public sid in the iframe URL.
	FrontchannelLogoutURI             string
	FrontchannelLogoutSessionRequired bool
	// BackchannelLogoutURI and BackchannelLogoutSessionRequired are the OIDC
	// Back-Channel Logout §2 registration metadata. The latter asks the OP to
	// include the public sid in the logout token.
	BackchannelLogoutURI             string
	BackchannelLogoutSessionRequired bool
}

// AllowsActor reports whether clientID is registered as an allowed actor.
func (c Client) AllowsActor(clientID string) bool {
	if clientID == "" {
		return false
	}
	for _, a := range c.AllowedActors {
		if a == clientID {
			return true
		}
	}
	return false
}

// User is a resource owner. PasswordHash is a password hash.
type User struct {
	ID           string
	Username     string
	PasswordHash string
	Email        string
	Scopes       []string
	// ACRLevels lists the authentication context class references this
	// resource owner may authenticate at (RFC 9470 §2). Empty (or nil) means
	// no ACR selection is allowed at login; the value is seeded and never
	// client-controlled.
	ACRLevels []string
}

// AuthorizationCode is a one-time code. Only the SHA-256 hash of the code
// value is stored, so a database read cannot replay codes.
type AuthorizationCode struct {
	CodeHash            string
	ClientID            string
	UserID              string
	RedirectURI         string
	Scope               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string // OIDC nonce from the authorization request, "" if none
	// GrantID identifies the grant this code starts. Tokens minted from the
	// code carry it, so a replayed code can revoke them. "" marks a record
	// that predates grant linking.
	GrantID string
	// Audience is the RFC 8707 resource indicators the code was authorized
	// for; nil for a record written before audiences existed.
	Audience []string
	// AuthorizationDetails is the validated RFC 9396 authorization_details
	// JSON array the code was authorized for; "" when none was requested.
	AuthorizationDetails string
	// SessionID binds the code to the login session that authorized it (the
	// stored record id, not the cookie secret or the public sid).
	SessionID string
	// AuthTime is the resource owner's authentication time copied from the
	// login session the code was issued under. The zero value marks a
	// non-browser grant (or a session that predates auth-time tracking) and
	// means no auth_time claim. It is never invented at redemption.
	AuthTime time.Time
	// ACR is the authentication context class reference the resource owner
	// authenticated at (RFC 9470 §2), copied from the login session the code
	// was issued under. Empty means no ACR was selected (or a session that
	// predates ACR tracking); it is emitted as the acr claim when non-empty.
	ACR       string
	ExpiresAt time.Time
}

// RefreshToken is one member of a rotation family. Only the token hash is
// stored.
type RefreshToken struct {
	TokenHash string
	FamilyID  string
	// Consumed is reported by GetByHash when the token has rotated or its
	// family has been revoked. Only Rotate can atomically consume a token.
	Consumed bool
	// GrantID is the grant the token belongs to; "" marks a record that
	// predates grant linking.
	GrantID  string
	ClientID string
	UserID   string
	Scope    string
	// Audience is the RFC 8707 resources the family is bound to; it never
	// widens on rotation. nil for a pre-audience record.
	Audience []string
	// DPoPJKT is the RFC 7638 thumbprint of the DPoP proof key a public
	// client's refresh token is bound to (RFC 9449 §5); "" means unbound.
	// It is carried unchanged along a rotation family.
	DPoPJKT string
	// AuthorizationDetails is the RFC 9396 authorization_details JSON array
	// granted to the family; it never widens on rotation. "" means none.
	AuthorizationDetails string
	ExpiresAt            time.Time
	// FamilyCreatedAt is when the rotation family's first token was issued. It
	// is copied to every member on rotation so the family's age cannot be
	// reset. Zero for a record written before it was tracked.
	FamilyCreatedAt time.Time
	// ACR is the authentication context class reference the resource owner
	// authenticated at (RFC 9470 §2), carried unchanged along a rotation
	// family so a refreshed access token keeps its acr claim. "" means none
	// (or a record written before ACR tracking).
	ACR string
	// AuthTime is when the resource owner authenticated, carried unchanged
	// along a rotation family so a refreshed access token keeps its auth_time
	// claim. Zero means none (or a record written before auth-time tracking).
	AuthTime time.Time
}

// AccessToken records an issued access token so it can be revoked and
// introspected. The JTI is the JWT's unique id (the "jti" claim) and is the
// primary key; the token value itself is a JWT signed with the server key and
// is never stored, only the jti and its lifecycle metadata.
type AccessToken struct {
	JTI string
	// GrantID is the grant the token was issued under; "" means unlinked
	// (a legacy record) and never matches a grant revocation.
	GrantID   string
	ClientID  string
	UserID    string
	Scope     string
	IssuedAt  time.Time
	ExpiresAt time.Time
	RevokedAt time.Time // zero when active
}

// Device authorization states (RFC 8628).
const (
	DevicePending  = "pending"
	DeviceApproved = "approved"
	DeviceDenied   = "denied"
)

// DeviceCode is one RFC 8628 device authorization. Only SHA-256 hashes of the
// device_code and of the normalized user_code are stored.
type DeviceCode struct {
	DeviceCodeHash string
	UserCodeHash   string
	ClientID       string
	Scope          string
	// Audience is the RFC 8707 resources requested at the device authorization
	// request; nil when none was recorded.
	Audience  []string
	Status    string // DevicePending | DeviceApproved | DeviceDenied
	UserID    string // set when approved
	ExpiresAt time.Time
	// Interval is the minimum polling interval in seconds; it grows by 5 each
	// time the client polls too fast (RFC 8628 §3.5).
	Interval int
	// LastPoll is the time of the previous token request (zero if none).
	LastPoll time.Time
	// Consumed is true once the approved authorization has been redeemed.
	Consumed bool
}

// PushedRequest is an RFC 9126 pushed authorization request. Only the
// validated authorization-request fields are kept; the request_uri value
// itself is stored as a hash.
type PushedRequest struct {
	URIHash       string
	ClientID      string
	RedirectURI   string
	Scope         string
	State         string
	CodeChallenge string
	Nonce         string
	// Audience is the validated RFC 8707 resource indicators, nil when none
	// was pushed.
	Audience []string
	// AuthorizationDetails is the validated RFC 9396 JSON array, "" if none.
	AuthorizationDetails string
	// Prompt is the raw, validated prompt value, carried so prompt=none can be
	// honoured (login_required) instead of an interactive login.
	Prompt string
	// MaxAge is the validated OIDC Core §3.1.2.1 max_age in seconds, 0 when
	// the pushed request did not carry one. It is re-checked against the
	// login session when the request_uri is presented at /oauth/authorize.
	MaxAge int64
	// HasMaxAge distinguishes an absent max_age from max_age=0 (re-authenticate
	// now), both of which leave MaxAge zero.
	HasMaxAge bool
	// ResponseMode is the validated RFC 9207 response_mode carried by the
	// pushed request ("query", "fragment" or "form_post").
	ResponseMode string
	// ACRValues is the raw, validated RFC 9470 acr_values parameter carried by
	// the pushed request, "" when none. It is re-checked against the login
	// session when the request_uri is presented at /oauth/authorize.
	ACRValues string
	ExpiresAt time.Time
}

// Approval records that a resource owner approved a client for a set of
// scopes. There is at most one row per (UserID, ClientID); a seeded or
// user-granted approval is always an explicit row.
type Approval struct {
	UserID    string
	ClientID  string
	Scopes    []string
	GrantedAt time.Time
}

// Covers reports whether every space-delimited scope in requested is part of
// the approved set. An empty request is covered by any approval.
func (a Approval) Covers(requested string) bool {
	have := make(map[string]bool, len(a.Scopes))
	for _, s := range a.Scopes {
		have[s] = true
	}
	for _, s := range strings.Fields(requested) {
		if !have[s] {
			return false
		}
	}
	return true
}

// ClientRepository stores registered clients.
type ClientRepository interface {
	// Create returns ErrConflict if the client ID exists.
	Create(ctx context.Context, c Client) error
	// Get returns ErrNotFound if absent.
	Get(ctx context.Context, id string) (Client, error)
	// Update replaces the mutable metadata of an existing client, leaving its
	// id and registration token digest untouched. ErrNotFound if absent.
	Update(ctx context.Context, c Client) error
	// Delete removes a client and its registration token. It is idempotent.
	Delete(ctx context.Context, id string) error
}

// UserRepository stores resource owners.
type UserRepository interface {
	// Create returns ErrConflict if the ID or username exists.
	Create(ctx context.Context, u User) error
	// GetByUsername returns ErrNotFound if absent.
	GetByUsername(ctx context.Context, username string) (User, error)
	// GetByID and GetByEmail back RFC 7523 subject mapping; both return
	// ErrNotFound if absent.
	GetByID(ctx context.Context, id string) (User, error)
	GetByEmail(ctx context.Context, email string) (User, error)
}

// TrustedIssuer is a RFC 7523 JWT-bearer issuer. Lists are stored as JSON.
type TrustedIssuer struct {
	ID               string
	Issuer           string
	JWKSURI          string
	AllowedAudiences []string
	// SubjectMapping is "sub" (default) or "email".
	SubjectMapping   string
	JITProvision     bool
	AllowedClientIDs []string
	Enabled          bool
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

// AllowsClient reports whether clientID may use this issuer; an empty list
// permits any client, mirroring the reference implementation.
func (ti TrustedIssuer) AllowsClient(clientID string) bool {
	if len(ti.AllowedClientIDs) == 0 {
		return true
	}
	for _, id := range ti.AllowedClientIDs {
		if id == clientID {
			return true
		}
	}
	return false
}

type TrustedIssuerRepository interface {
	// Put inserts or updates an issuer keyed by ID.
	Put(ctx context.Context, ti TrustedIssuer) error
	// Get returns ErrNotFound when the issuer URI is not registered.
	Get(ctx context.Context, issuer string) (TrustedIssuer, error)
	List(ctx context.Context) ([]TrustedIssuer, error)
	// Delete removes an issuer by ID and returns ErrNotFound if absent.
	Delete(ctx context.Context, id string) error
}

// JWTReplayRepository stores recorded jti values until their assertion
// expires. Scope separates client assertions from issuer grants.
type JWTReplayRepository interface {
	// InsertIfAbsent returns ErrConflict when an unexpired entry exists. now
	// is caller-supplied so expiration checks are deterministic in tests.
	InsertIfAbsent(ctx context.Context, scope, jti string, now, expiresAt time.Time) error
}

// ReauthRepository makes a re-authentication binding single use: the exact
// binding that oversaw one successful max_age re-authentication may issue at
// most one code, however many times its continuation is replayed within the
// binding's validity window. An entry lives until expiresAt (the reauth TTL);
// expired entries may be burned again.
type ReauthRepository interface {
	// ConsumeReauth atomically claims a binding by its hash. Exactly one of
	// any number of concurrent callers succeeds; a second claim returns
	// ErrAlreadyConsumed. An unexpired entry means the binding was already
	// spent. now is caller-supplied so expiry is deterministic in tests.
	ConsumeReauth(ctx context.Context, bindingHash string, now, expiresAt time.Time) error
}

// Session is a server-side record of one resource-owner login. ID is an opaque
// identifier (the session package stores a hash of the value in the cookie).
// PublicID is a separate, random public sid for OIDC logout; it is never the
// cookie secret and is not derived from it. ClientIDs records which clients
// received tokens under this session.
type Session struct {
	ID        string
	PublicID  string
	Username  string
	ClientIDs []string
	ExpiresAt time.Time
	// AuthTime is the moment the resource owner actually authenticated (the
	// injected clock's "now" at successful login). It is carried into the
	// id_token as the auth_time claim (OIDC Core 1.0 §2, §3.1.2.1). The zero
	// value marks a session that predates auth-time tracking, i.e. unknown.
	AuthTime time.Time
	// ACR is the authentication context class reference the resource owner
	// authenticated at (RFC 9470 §2), empty when none was selected. It is
	// carried into access and id tokens as the acr claim when non-empty.
	ACR string
}

// SessionRepository stores resource-owner login sessions so the server, not
// the browser, decides whether a session is still live.
type SessionRepository interface {
	// Create returns ErrConflict if the ID exists.
	Create(ctx context.Context, s Session) error
	// Get returns the session record by its internal id, or ErrNotFound. The
	// record includes the public sid and the clients that have received tokens.
	Get(ctx context.Context, id string) (Session, error)
	// RecordClient adds clientID to the session's set of clients that received
	// tokens; repeated calls are idempotent. An unknown session returns
	// ErrNotFound.
	RecordClient(ctx context.Context, id, clientID string, at time.Time) error
	// Active reports whether a session with this ID exists for username, has
	// not expired at now and has not been revoked.
	Active(ctx context.Context, id, username string, now time.Time) (bool, error)
	// Revoke ends one session. It is idempotent and ignores unknown IDs.
	Revoke(ctx context.Context, id string, now time.Time) error
	// RevokeAllForUser ends every live session of username.
	RevokeAllForUser(ctx context.Context, username string, now time.Time) error
	// LatestStepUpForUser returns the acr/auth_time of username's highest-
	// assurance live session, where assurance ranks by position in acrLevels
	// (the resource owner's own ordered list), ok=false when no live session
	// records a listed acr. A refresh rotation uses it to re-derive the owner's
	// current step-up context without ever downgrading it.
	LatestStepUpForUser(ctx context.Context, username string, acrLevels []string, now time.Time) (acr string, authTime time.Time, ok bool, err error)
}

// AuthCodeRepository stores one-time authorization codes.
type AuthCodeRepository interface {
	// Create returns ErrConflict if the hash exists.
	Create(ctx context.Context, c AuthorizationCode) error
	// Consume atomically marks the code consumed and returns it. Exactly one
	// of any number of concurrent callers succeeds. A second call returns
	// ErrAlreadyConsumed; an unknown hash returns ErrNotFound. Expiry is the
	// caller's decision (an expired code is still burned).
	Consume(ctx context.Context, codeHash string, now time.Time) (AuthorizationCode, error)
	// GetByHash returns the code without consuming it, even when it was
	// already consumed or has expired. It returns ErrNotFound for an unknown
	// hash. It lets a replay be tied back to the grant the code started.
	GetByHash(ctx context.Context, codeHash string) (AuthorizationCode, error)
}

// RefreshTokenRepository stores refresh tokens and their rotation families.
type RefreshTokenRepository interface {
	// Create returns ErrConflict if the hash exists.
	Create(ctx context.Context, t RefreshToken) error
	// GetByHash returns the token without marking it rotated. It returns
	// ErrNotFound when the token does not exist, and the record even when it
	// has been rotated or its family revoked (the caller decides what that
	// means). It lets a grant check client binding and scope against the
	// original token before any consuming rotation.
	GetByHash(ctx context.Context, tokenHash string) (RefreshToken, error)
	// Rotate atomically marks the token rotated and returns it. If it was
	// already rotated or its family revoked it returns ErrAlreadyConsumed;
	// unknown hashes return ErrNotFound.
	Rotate(ctx context.Context, tokenHash string, now time.Time) (RefreshToken, error)
	// RevokeFamily revokes every token in the family and reports how many
	// were newly revoked. Revoking an unknown or already-revoked family is
	// not an error.
	RevokeFamily(ctx context.Context, familyID string, now time.Time) (int, error)
	// RevokeByClient revokes every refresh token belonging to clientID and
	// reports the number newly revoked. Unknown clients match nothing.
	RevokeByClient(ctx context.Context, clientID string, now time.Time) (int, error)
}

// AccessTokenRepository stores issued access tokens for revocation and
// introspection.
type AccessTokenRepository interface {
	// Create returns ErrConflict if the jti exists.
	Create(ctx context.Context, t AccessToken) error
	// GetByJTI returns ErrNotFound if the jti does not exist.
	GetByJTI(ctx context.Context, jti string) (AccessToken, error)
	// Revoke marks the token revoked and reports whether it was newly
	// revoked. Revoking an unknown or already-revoked token is not an error.
	Revoke(ctx context.Context, jti string, now time.Time) (bool, error)
	// RevokeByGrant revokes, in one statement, every active access token
	// issued under grantID and reports how many were newly revoked. Revoking
	// an unknown or already-revoked grant is not an error. An empty grantID
	// matches nothing: "" marks unlinked legacy rows, never a wildcard.
	RevokeByGrant(ctx context.Context, grantID string, now time.Time) (int, error)
	// RevokeByClient revokes every access token issued to clientID and
	// reports the number newly revoked. Unknown clients match nothing.
	RevokeByClient(ctx context.Context, clientID string, now time.Time) (int, error)
}

// ApprovalRepository stores resource-owner approvals of clients.
type ApprovalRepository interface {
	// Get returns ErrNotFound when the user has not approved the client.
	Get(ctx context.Context, userID, clientID string) (Approval, error)
	// Put records the approval, replacing any earlier row for the same
	// (user, client) pair.
	Put(ctx context.Context, a Approval) error
}

// DeviceCodeRepository stores RFC 8628 device authorizations.
type DeviceCodeRepository interface {
	// Create returns ErrConflict if either hash exists.
	Create(ctx context.Context, d DeviceCode) error
	// GetByHash returns ErrNotFound if absent. The record is returned even if
	// it is expired, decided or consumed; the caller decides what that means.
	GetByHash(ctx context.Context, deviceCodeHash string) (DeviceCode, error)
	// GetByUserCodeHash returns ErrNotFound if absent. Like GetByHash it
	// returns the record whatever its state; it never modifies anything.
	GetByUserCodeHash(ctx context.Context, userCodeHash string) (DeviceCode, error)
	// Decide atomically moves the authorization with this user-code hash from
	// pending to approved or denied (status) and records userID. Exactly one of
	// any number of concurrent callers succeeds; a decided or consumed
	// authorization returns ErrAlreadyConsumed, an unknown hash ErrNotFound.
	// Expiry is the caller's decision.
	Decide(ctx context.Context, userCodeHash, status, userID string) (DeviceCode, error)
	// RecordPoll stores the time of a token request and the (possibly
	// increased) interval. The stored interval is never lowered, so a racing
	// poller cannot undo a slow_down increase.
	RecordPoll(ctx context.Context, deviceCodeHash string, at time.Time, interval int) error
	// Consume atomically spends an approved authorization. A second call, or
	// a call on a pending/denied one, returns ErrAlreadyConsumed; an unknown
	// hash returns ErrNotFound.
	Consume(ctx context.Context, deviceCodeHash string, now time.Time) (DeviceCode, error)
}

// PushedRequestRepository stores RFC 9126 pushed authorization requests.
type PushedRequestRepository interface {
	// Create returns ErrConflict if the hash exists.
	Create(ctx context.Context, r PushedRequest) error
	// GetByHash returns the request without consuming it (ErrNotFound if
	// absent or already consumed).
	GetByHash(ctx context.Context, uriHash string) (PushedRequest, error)
	// Consume atomically spends the request. Exactly one of any number of
	// concurrent callers succeeds; later calls return ErrAlreadyConsumed, an
	// unknown hash ErrNotFound. Expiry is the caller's decision.
	Consume(ctx context.Context, uriHash string, now time.Time) (PushedRequest, error)
}

// Repositories groups the repositories. A Store exposes them in autocommit
// mode; WithTx hands the same set bound to one transaction.
type Repositories interface {
	Clients() ClientRepository
	Users() UserRepository
	AuthCodes() AuthCodeRepository
	RefreshTokens() RefreshTokenRepository
	AccessTokens() AccessTokenRepository
	DeviceCodes() DeviceCodeRepository
	PushedRequests() PushedRequestRepository
	Approvals() ApprovalRepository
	Sessions() SessionRepository
	TrustedIssuers() TrustedIssuerRepository
	JWTReplays() JWTReplayRepository
	Reauths() ReauthRepository
}

// Store is the storage port every adapter (SQLite now, PostgreSQL later)
// implements and the shared contract suite verifies.
type Store interface {
	Repositories
	// WithTx runs fn in one transaction: commit if fn returns nil, roll back
	// on error or panic (re-panicking). fn must use only the Repositories it
	// is given.
	WithTx(ctx context.Context, fn func(ctx context.Context, tx Repositories) error) error
	// Ping reports whether the backing store is reachable.
	Ping(ctx context.Context) error
	// Close releases resources.
	Close() error
}

// RevokeGrant ends a grant: it revokes the refresh family and every access
// token issued under it in one transaction, so a failure leaves neither half
// applied. Both steps are idempotent, so repeating the call (including from a
// concurrent request) is safe. familyID or grantID may be empty when the grant
// has no refresh family or no linked access tokens.
func RevokeGrant(ctx context.Context, store Store, familyID, grantID string, now time.Time) error {
	return store.WithTx(ctx, func(ctx context.Context, tx Repositories) error {
		if familyID != "" {
			if _, err := tx.RefreshTokens().RevokeFamily(ctx, familyID, now); err != nil {
				return err
			}
		}
		if grantID != "" {
			if _, err := tx.AccessTokens().RevokeByGrant(ctx, grantID, now); err != nil {
				return err
			}
		}
		return nil
	})
}
