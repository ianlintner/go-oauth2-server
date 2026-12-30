// Package authcode implements the authorization-code slice of the server:
// authorization request validation (exact redirect URI matching, S256-only
// PKCE, scope), one-time code issuance, client authentication at the token
// endpoint, and atomic single-use code redemption.
//
// It is independent of HTTP: the server package parses requests (rejecting
// duplicated parameters first, see oauth.ParseParams) and renders the results.
// Every failure is a typed *oauth.Error; storage failures surface as
// server_error without leaking detail.
package authcode

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// Defaults. Codes are short-lived (RFC 6749 §4.1.2 recommends at most ten
// minutes; a code is only needed for one immediate back-channel request).
const (
	DefaultCodeTTL        = 60 * time.Second
	DefaultAccessTokenTTL = time.Hour

	codeBytes  = 32 // 256 bits of entropy
	tokenBytes = 32

	// maxMaxAge bounds the accepted max_age value. OIDC Core §3.1.2.1 leaves
	// the value unbounded, but it is compared against an elapsed-time
	// difference of at most a session lifetime, so any larger value is
	// operationally "forever" and a tighter bound keeps the parse
	// overflow-safe and deterministic.
	maxMaxAge = int64(1<<31 - 1)
)

// Grant and method names.
const (
	GrantAuthorizationCode = "authorization_code"
	GrantClientCredentials = "client_credentials"
	GrantRefreshToken      = "refresh_token"
	GrantJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer" // #nosec G101 -- public RFC 7523 URN, not a credential

	MethodBasic = "client_secret_basic"
	MethodPost  = "client_secret_post"

	// MethodPrivateKeyJWT is RFC 7523 §2.2 client authentication, implemented
	// together with the JWT-bearer authorization grant.
	MethodPrivateKeyJWT = oauth.MethodPrivateKeyJWT

	// MethodClientSecretJWT is RFC 7523 §2.2 client authentication keyed by
	// the client's shared secret (HMAC).
	MethodClientSecretJWT = oauth.MethodClientSecretJWT
)

// DefaultRefreshTokenTTL is how long a minted refresh token stays usable when
// the Service is not told otherwise. Refresh tokens are rotated on every use,
// so this bounds one token; DefaultMaxRefreshFamilyAge bounds the family.
const DefaultRefreshTokenTTL = token.DefaultRefreshTokenTTL

// DefaultMaxRefreshFamilyAge is the longest a rotation family stays usable,
// counted from its first token; rotation does not extend it.
const DefaultMaxRefreshFamilyAge = token.DefaultMaxRefreshFamilyAge

// ErrInvalidCredentials is returned for every failed resource-owner login:
// unknown user, wrong password and empty input are indistinguishable.
var ErrInvalidCredentials = errors.New("authcode: invalid credentials")

// Config configures a Service.
type Config struct {
	Store  oauth.Store
	Clock  oauth.Clock
	Random oauth.Random

	// AllowInsecureRedirects permits plain-http non-loopback redirect URIs
	// (development only; refused in production by internal/config).
	AllowInsecureRedirects bool

	CodeTTL        time.Duration // DefaultCodeTTL when zero
	AccessTokenTTL time.Duration // DefaultAccessTokenTTL when zero

	// Tokens, when set, mints signed RFC 9068 access tokens (and their
	// revocation/introspection records) instead of the legacy opaque
	// placeholder. It is wired by the app; nil keeps the self-contained
	// behaviour the shared contract tests rely on before the token-lifecycle
	// slice is assembled.
	Tokens *token.Service

	// RefreshTokenTTL is the lifetime of one refresh token (DefaultRefreshTokenTTL
	// when zero). Ignored when Tokens is nil.

	// MaxRefreshFamilyAge is the fixed maximum age of a rotation family,
	// measured from its first token; rotation cannot extend it, and a rotation
	// past it fails with invalid_grant and revokes the family.
	// DefaultMaxRefreshFamilyAge when zero.
	MaxRefreshFamilyAge time.Duration
	RefreshTokenTTL     time.Duration

	// MaxConcurrentHashes bounds how many password-hash computations may run
	// at once in this process. A request that cannot take a slot immediately
	// is refused with temporarily_unavailable (HTTP 429), never queued.
	// DefaultMaxConcurrentHashes() when zero; negative disables the bound.
	MaxConcurrentHashes int

	// AuthFailureLimit is how many failed client or resource-owner
	// authentications one presented identifier may accumulate per minute
	// before further attempts are refused without computing a hash.
	// DefaultAuthFailureLimit when zero; negative disables the limit. The
	// limits are per process.
	AuthFailureLimit int

	// HashObserver, when set, is called each time a hash computation starts
	// (while it holds a concurrency slot). It exists for tests and telemetry.
	HashObserver func()

	// MaxDelegationDepth bounds the RFC 8693 act chain of a token minted by
	// the token-exchange grant. DefaultMaxDelegationDepth when zero.
	MaxDelegationDepth int

	// JWKSCache fetches and caches remote verification keys (trusted issuers
	// and private_key_jwt clients). Issuer and TokenEndpoint are the accepted
	// assertion audiences.
	JWKSCache     *jwtassert.Cache
	Issuer        string
	TokenEndpoint string

	// AuthorizationDetailsTypes are the RFC 9396 types accepted in addition
	// to DefaultAuthorizationDetailsType.
	AuthorizationDetailsTypes []string

	// RequireSignedRequestObject is the RFC 9101 §10.5 server-wide policy:
	// when true every authorization request must use a signed request
	// object, whatever the client's own metadata says.
	RequireSignedRequestObject bool

	// ConformanceMode permits RFC 8707 §2 resource URIs for clients with an
	// empty Resources allow-list (settled B4). Production stays fail-closed.
	ConformanceMode bool
	// ProtectedResources carries the seeded RFC 9728 registry entries whose
	// allowed_clients ACLs are enforced on a matching resource.
	ProtectedResources []conformance.ProtectedResource
}

// Service is the authorization-code engine.
type Service struct {
	store    oauth.Store
	clock    oauth.Clock
	rnd      oauth.Random
	insecure bool
	codeTTL  time.Duration
	tokenTTL time.Duration

	tokens       *token.Service
	refreshTTL   time.Duration
	maxFamilyAge time.Duration

	maxDelegationDepth int

	jwksCache     *jwtassert.Cache
	issuer        string
	tokenEndpoint string

	rarTypes      []string
	requireSigned bool

	conformanceMode    bool
	protectedResources []conformance.ProtectedResource

	// failures rate-limits failed device user-code entry per signed-in user.
	failures failureLimiter

	// dummyHash is verified against when a client or user does not exist so
	// that a missing identity costs the same as a wrong secret.
	dummyHash string

	// gate bounds concurrent hash computations; clientFails, userFails and
	// sourceFails are the in-process failed-attempt budgets.
	gate        hashGate
	hashHook    func()
	clientFails *attemptLimiter
	userFails   *attemptLimiter
	sourceFails *attemptLimiter
}

// New validates cfg and returns a Service. It fails closed when a dependency
// is missing rather than defaulting one.
func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Clock == nil || cfg.Random == nil {
		return nil, errors.New("authcode: store, clock and random source are required")
	}
	s := &Service{
		store: cfg.Store, clock: cfg.Clock, rnd: cfg.Random,
		insecure: cfg.AllowInsecureRedirects,
		codeTTL:  cfg.CodeTTL, tokenTTL: cfg.AccessTokenTTL,
		tokens:     cfg.Tokens,
		refreshTTL: cfg.RefreshTokenTTL, maxFamilyAge: cfg.MaxRefreshFamilyAge,
		hashHook: cfg.HashObserver,

		maxDelegationDepth: cfg.MaxDelegationDepth,
		jwksCache:          cfg.JWKSCache,
		issuer:             cfg.Issuer,
		tokenEndpoint:      advertisedTokenEndpoint(cfg.Issuer, cfg.TokenEndpoint),
		rarTypes:           supportedRARTypes(cfg.AuthorizationDetailsTypes),
		requireSigned:      cfg.RequireSignedRequestObject,
		conformanceMode:    cfg.ConformanceMode,
		protectedResources: cfg.ProtectedResources,
	}
	if s.maxDelegationDepth <= 0 {
		s.maxDelegationDepth = DefaultMaxDelegationDepth
	}
	maxHashes, failLimit := cfg.MaxConcurrentHashes, cfg.AuthFailureLimit
	if maxHashes == 0 {
		maxHashes = DefaultMaxConcurrentHashes()
	}
	if failLimit == 0 {
		failLimit = DefaultAuthFailureLimit
	}
	s.gate = newHashGate(maxHashes)
	s.clientFails = newAttemptLimiter(failLimit, authFailureWindow)
	s.userFails = newAttemptLimiter(failLimit, authFailureWindow)
	s.sourceFails = newAttemptLimiter(failLimit*sourceLimitFactor, authFailureWindow)
	if s.codeTTL <= 0 {
		s.codeTTL = DefaultCodeTTL
	}
	if s.tokenTTL <= 0 {
		s.tokenTTL = DefaultAccessTokenTTL
	}
	if s.maxFamilyAge <= 0 {
		if cfg.Tokens != nil {
			s.maxFamilyAge = cfg.Tokens.RefreshPolicy().MaxFamilyAge
		} else {
			s.maxFamilyAge = DefaultMaxRefreshFamilyAge
		}
	}
	if s.refreshTTL <= 0 {
		if cfg.Tokens != nil {
			s.refreshTTL = cfg.Tokens.RefreshPolicy().TTL
		} else {
			s.refreshTTL = DefaultRefreshTokenTTL
		}
	}
	junk, err := cfg.Random.Bytes(16)
	if err != nil {
		return nil, fmt.Errorf("authcode: seed dummy hash: %w", err)
	}
	s.dummyHash, err = secret.Hash(cfg.Random, hex.EncodeToString(junk))
	if err != nil {
		return nil, fmt.Errorf("authcode: dummy hash: %w", err)
	}
	return s, nil
}

// AuthRequest is a validated authorization request.
type AuthRequest struct {
	Client        oauth.Client
	RedirectURI   string // the exact URI that was requested (loopback port included)
	State         string
	Scope         string
	CodeChallenge string
	Nonce         string   // OIDC nonce, echoed in the id_token
	Audience      []string // validated RFC 8707 resources, nil when none was requested
	// AuthorizationDetails is the validated RFC 9396 JSON array, "" if none.
	AuthorizationDetails string
	// SessionID is the stored id of the login session this authorization was
	// granted under, "" for a non-browser grant. It binds the code to the
	// session for public sid and RP-notification bookkeeping.
	SessionID string
	// AuthTime is the resource owner's authentication time (from the login
	// session) when the authorization is granted under a browser session; the
	// zero value for a non-browser grant. It is persisted on the code and
	// emitted as the id_token auth_time claim at redemption.
	AuthTime time.Time
	// ACR is the authentication context class reference the resource owner
	// authenticated at (RFC 9470 §2), copied from the login session when the
	// authorization is granted under a browser session; "" for a non-browser
	// grant or a session without an ACR. It is persisted on the code and
	// emitted as the acr claim when non-empty.
	ACR string
	// ACRValues is the requested space-delimited acr_values set parsed out of
	// the authorization request (nil when none was requested). Enforced at
	// the authorize endpoint against ACR.
	ACRValues []string
	// MaxAge is the validated OIDC Core §3.1.2.1 max_age in seconds, 0 when
	// the request did not carry one. It is re-checked against the login
	// session at the authorize endpoint.
	MaxAge int64
	// HasMaxAge distinguishes an absent max_age from max_age=0 (re-authenticate
	// now): both leave MaxAge zero but only the latter sets HasMaxAge.
	HasMaxAge bool
	// Prompt is the raw, validated space-delimited prompt value, carried so
	// the authorize endpoint can honour prompt=none (login_required) on a
	// pushed request without showing an interactive login.
	Prompt string
	// ResponseMode is the validated RFC 9207 response_mode: "query" (the
	// default), "fragment" or "form_post". It determines how the
	// authorization response (and its redirectable errors) is delivered.
	ResponseMode string
}

// Response modes (RFC 9207 §3.1 / OIDC Core §3.3.2.1.1). This server
// implements only the closed set below; any other value is refused with
// invalid_request, never redirected.
const (
	ResponseModeQuery    = "query"
	ResponseModeFragment = "fragment"
	ResponseModeFormPost = "form_post"
)

// ParseResponseMode validates and normalizes an RFC 9207 response_mode value.
// "" and "query" normalize to "query"; "fragment" and "form_post" pass
// through verbatim; any other value returns oauth.InvalidRequest("unsupported
// response_mode"). The returned mode is never empty on success.
func ParseResponseMode(raw string) (string, error) {
	switch raw {
	case "", ResponseModeQuery:
		return ResponseModeQuery, nil
	case ResponseModeFragment, ResponseModeFormPost:
		return raw, nil
	default:
		return "", oauth.InvalidRequest("unsupported response_mode")
	}
}

// TokenResponse is a successful token response (RFC 6749 §5.1).
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	// IssuedTokenType is the RFC 8693 §2.2.1 token-type URN of the issued
	// token; set only by the token-exchange grant.
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	// AuthorizationDetails are the RFC 9396 §7 details granted to the access
	// token.
	AuthorizationDetails json.RawMessage `json:"authorization_details,omitempty"`
}

// ---- authorization endpoint ----

// ResolveClient performs the checks whose failure must never redirect
// (RFC 6749 §4.1.2.1): a missing or unknown client, or a missing or
// unregistered redirect URI, is reported to the resource owner instead,
// because redirecting would make the server an open redirector.
//
// It returns the client and the requested redirect URI, which may differ from
// the registered string only by the port of a loopback literal (RFC 8252 §7.3).
func (s *Service) ResolveClient(ctx context.Context, p oauth.Params) (oauth.Client, string, error) {
	id := p.Get("client_id")
	if id == "" {
		return oauth.Client{}, "", oauth.InvalidRequest("client_id is required")
	}
	c, err := s.store.Clients().Get(ctx, id)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		// 401 follows the shared contract; no challenge is attached because
		// no client authentication was attempted at this endpoint.
		return oauth.Client{}, "", oauth.InvalidClient("unknown client", false).WithStatus(401)
	case err != nil:
		return oauth.Client{}, "", oauth.ServerError(err)
	}
	uri := p.Get("redirect_uri")
	if uri == "" {
		return oauth.Client{}, "", oauth.InvalidRequest("redirect_uri is required")
	}
	if !oauth.MatchRedirectURI(c.RedirectURIs, uri, s.insecure) {
		return oauth.Client{}, "", oauth.InvalidRequest("redirect_uri does not match a registered URI")
	}
	return c, uri, nil
}

// ValidateRequest checks the remaining authorization parameters of a plain
// (query-string) authorization request. Its errors are safe to deliver
// through the (already validated) redirect URI.
func (s *Service) ValidateRequest(c oauth.Client, redirectURI string, p oauth.Params) (AuthRequest, error) {
	return s.ValidateAuthRequest(c, redirectURI, p, false)
}

// ValidateAuthRequest is ValidateRequest for parameters that may come from a
// verified request object (fromObject, see RequestObjectParams). A client or
// server requiring signed request objects (RFC 9101 §10.5) refuses any other
// request.
func (s *Service) ValidateAuthRequest(c oauth.Client, redirectURI string, p oauth.Params, fromObject bool) (AuthRequest, error) {
	switch rt := p.Get("response_type"); rt {
	case "":
		return AuthRequest{}, oauth.InvalidRequest("response_type is required")
	case "code":
	default:
		// Implicit (token), hybrid and ID-token response types are not
		// supported; nothing but a code is ever returned in a redirect.
		return AuthRequest{}, oauth.UnsupportedResponseType("only response_type=code is supported")
	}
	// A request object is resolved (RequestObjectParams) and a pushed
	// request_uri redeemed (RedeemPushed) before this runs; the parameters
	// reaching here never carry either, and an unresolved one is refused
	// rather than ignored.
	if p.Has("request") || p.Has("request_uri") {
		return AuthRequest{}, oauth.InvalidRequest("request and request_uri must be resolved first")
	}
	if !fromObject && s.signedObjectRequired(c) {
		return AuthRequest{}, oauth.InvalidRequest("this client must use a signed request object")
	}
	if !grantAllowed(c, GrantAuthorizationCode) {
		return AuthRequest{}, oauth.UnauthorizedClient("client may not use the authorization code grant")
	}

	challenge := p.Get("code_challenge")
	if challenge == "" {
		return AuthRequest{}, oauth.InvalidRequest("code_challenge is required (PKCE)")
	}
	switch m := p.Get("code_challenge_method"); m {
	case "":
		return AuthRequest{}, oauth.InvalidRequest("code_challenge_method is required")
	case oauth.MethodS256:
	default:
		return AuthRequest{}, oauth.InvalidRequest("only code_challenge_method=S256 is supported")
	}
	if !oauth.ValidCodeChallenge(challenge) {
		return AuthRequest{}, oauth.InvalidRequest("code_challenge is malformed")
	}

	scope, err := validateScope(c, p.Get("scope"))
	if err != nil {
		return AuthRequest{}, err
	}
	audience, err := s.validateResources(c, p.Values("resource"))
	if err != nil {
		return AuthRequest{}, err
	}
	details, err := s.parseAuthorizationDetails(p.Get("authorization_details"))
	if err != nil {
		return AuthRequest{}, err
	}
	maxAge, maxAgeSet, err := parseMaxAge(p)
	if err != nil {
		return AuthRequest{}, err
	}
	prompt, err := parsePrompt(p)
	if err != nil {
		return AuthRequest{}, err
	}
	mode, err := ParseResponseMode(p.Get("response_mode"))
	if err != nil {
		return AuthRequest{}, err
	}
	acrValues, err := ParseACRValues(p.Get("acr_values"))
	if err != nil {
		return AuthRequest{}, err
	}
	return AuthRequest{
		Client: c, RedirectURI: redirectURI, State: p.Get("state"),
		Scope: scope, CodeChallenge: challenge, Nonce: p.Get("nonce"), Audience: audience,
		AuthorizationDetails: details, MaxAge: maxAge, HasMaxAge: maxAgeSet, Prompt: prompt,
		ResponseMode: mode, ACRValues: acrValues,
	}, nil
}

// parseMaxAge parses and validates the OIDC Core §3.1.2.1 max_age parameter.
// It accepts only a non-negative ASCII decimal integer within an overflow-safe
// bound; anything else (negative, fractional, non-numeric, over the bound) is
// an invalid_request. An absent or empty value is "no max_age" (RFC 6749 §3.1
// treats a parameter sent without a value as omitted, and both ParseParams and
// ParamsFromMap already drop empty values); the second result reports presence
// so max_age=0 (re-authenticate now) is distinguished from absent.
func parseMaxAge(p oauth.Params) (int64, bool, error) {
	raw := p.Get("max_age")
	if raw == "" {
		return 0, false, nil
	}
	// OIDC Core §3.1.2.1 defines max_age as a non-negative integer. strconv
	// accepts a leading sign (ParseInt("+3600") and ParseInt("-0") both
	// succeed); the grammar here is strictly ASCII decimal digits, so reject
	// any non-digit up front rather than accepting an encoded sign.
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false, oauth.InvalidRequest("max_age must be a non-negative integer")
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false, oauth.InvalidRequest("max_age must be a non-negative integer")
	}
	if v > maxMaxAge {
		return 0, false, oauth.InvalidRequest("max_age is too large")
	}
	return v, true, nil
}

// parsePrompt validates the OIDC Core §3.1.2.1 prompt parameter. prompt is a
// space-delimited, case-sensitive set of the values none, login, consent and
// select_account. none MUST NOT be combined with any other value, and any
// unknown value is an error; both are reported as invalid_request (sent to the
// validated redirect URI as an authorization error). select_account is
// accepted and treated like login: this server has a single authenticated
// account per session, so selecting among accounts is equivalent to forcing
// re-authentication. The result is passed to the authorize endpoint, which
// honours none (login_required/consent_required), login/select_account
// (re-authentication) and consent (the approval page).
func parsePrompt(p oauth.Params) (string, error) {
	raw := p.Get("prompt")
	if raw == "" {
		return "", nil
	}
	// prompt is a space-delimited ASCII set, exactly. A value that is
	// entirely whitespace, or that uses tab/newline/Unicode separators, is
	// not a space-delimited set: strings.Fields would silently accept tab and
	// Unicode separators, so split on the single ASCII space only and reject
	// any empty token that a doubled space or leading/trailing space would
	// produce.
	parts := strings.Split(raw, " ")
	none := false
	seen := make(map[string]bool, len(parts))
	for _, v := range parts {
		// A doubled space, a leading/trailing space, or any non-ASCII
		// separator leaves an empty token — always malformed.
		if v == "" {
			return "", oauth.InvalidRequest("prompt must be a space-delimited set of ASCII values")
		}
		for i := 0; i < len(v); i++ {
			if b := v[i]; b < 0x21 || b > 0x7e {
				return "", oauth.InvalidRequest("prompt contains a non-ASCII value")
			}
		}
		switch v {
		case "none":
			none = true
		case "login", "consent", "select_account":
		default:
			return "", oauth.InvalidRequest("prompt contains an unsupported value")
		}
		if seen[v] {
			return "", oauth.InvalidRequest("prompt contains a duplicated value")
		}
		seen[v] = true
	}
	if none && len(parts) > 1 {
		return "", oauth.InvalidRequest("prompt=none must not be combined with other prompt values")
	}
	if len(parts) == 0 {
		return "", oauth.InvalidRequest("prompt must be a space-delimited set of ASCII values")
	}
	// Re-join on the single space so the stored prompt is canonical ASCII and
	// cannot carry a tab/newline that downstream splitting would honour.
	return strings.Join(parts, " "), nil
}

// IssueCode creates a one-time authorization code for userID and returns it.
// Only the SHA-256 of the code is stored, together with everything the
// redemption must re-check (client, exact redirect URI, PKCE challenge).
func (s *Service) IssueCode(ctx context.Context, req AuthRequest, userID string) (string, error) {
	raw, err := s.rnd.Bytes(codeBytes)
	if err != nil {
		return "", oauth.ServerError(err)
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	grantID, err := s.newGrantID()
	if err != nil {
		return "", err
	}
	rec := oauth.AuthorizationCode{
		GrantID:              grantID,
		CodeHash:             hashCode(code),
		ClientID:             req.Client.ID,
		UserID:               userID,
		RedirectURI:          req.RedirectURI,
		Scope:                req.Scope,
		CodeChallenge:        req.CodeChallenge,
		CodeChallengeMethod:  oauth.MethodS256,
		Nonce:                req.Nonce,
		Audience:             req.Audience,
		AuthorizationDetails: req.AuthorizationDetails,
		SessionID:            req.SessionID,
		AuthTime:             req.AuthTime,
		ACR:                  req.ACR,
		ExpiresAt:            s.clock.Now().Add(s.codeTTL),
	}
	if err := s.store.AuthCodes().Create(ctx, rec); err != nil {
		return "", oauth.ServerError(err)
	}
	return code, nil
}

// ConsumeReauthBinding atomically spends a max_age re-authentication binding
// at the moment a code is issued under it, so the continuation that proves a
// fresh login can mint at most one code however many times it is replayed
// within the reauth TTL. bindingHash is a hash of the binding token (never the
// token itself). It returns oauth.ErrAlreadyConsumed when this binding already
// oversaw a code; the caller then treats the login as not yet re-done.
// bindingExpiryMargin keeps spent demand/binding records in the store slightly
// past the strict token TTL so sub-second truncation or exact-boundary checks
// can never prune a spent row while the corresponding token is still verifiable.
const bindingExpiryMargin = time.Minute

func (s *Service) ConsumeReauthBinding(ctx context.Context, bindingHash string) error {
	now := s.clock.Now()
	return s.store.Reauths().ConsumeReauth(ctx, bindingHash, now, now.Add(session.ReauthTTL()+bindingExpiryMargin))
}

// ConsumeReauthDemand atomically spends a ReauthProof demand nonce at login
// submission so repeating the same login form cannot mint a second binding.
func (s *Service) ConsumeReauthDemand(ctx context.Context, demandHash string) error {
	now := s.clock.Now()
	return s.store.Reauths().ConsumeReauth(ctx, demandHash, now, now.Add(session.ReauthTTL()+bindingExpiryMargin))
}

// ConsumeConsentBinding atomically spends a prompt=consent completion binding
// at the moment a code is issued under it, so the post-approval continuation
// that proves the consent just happened can mint at most one code however many
// times it is replayed within the consent TTL. bindingHash is a domain-separated
// hash of the stable demand nonce, stored in the same single-use repository the
// re-authentication bindings use. It returns oauth.ErrAlreadyConsumed on a
// replay; the caller then treats the consent as not yet completed.
func (s *Service) ConsumeConsentBinding(ctx context.Context, bindingHash string) error {
	now := s.clock.Now()
	return s.store.Reauths().ConsumeReauth(ctx, bindingHash, now, now.Add(session.ReauthTTL()+bindingExpiryMargin))
}

// ConsumeConsentDemand atomically spends a ConsentProof demand nonce at consent
// submission so repeating the same approval POST cannot mint a second binding.
func (s *Service) ConsumeConsentDemand(ctx context.Context, demandHash string) error {
	now := s.clock.Now()
	return s.store.Reauths().ConsumeReauth(ctx, demandHash, now, now.Add(session.ReauthTTL()+bindingExpiryMargin))
}

// newGrantID returns a fresh random grant id (128 bits, never client-supplied).
func (s *Service) newGrantID() (string, error) {
	b, err := s.rnd.Bytes(16)
	if err != nil {
		return "", oauth.ServerError(err)
	}
	return hex.EncodeToString(b), nil
}

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// codeFamilyID and codeJTI derive the refresh-token family and the access
// token jti of a code redemption from the code's hash. Neither is a secret
// (the refresh token value and the JWT signature are), and deriving them
// lets a replay of the code find and revoke exactly what it issued without
// a persisted code→token link.
func codeFamilyID(codeHash string) string {
	sum := sha256.Sum256([]byte("family:" + codeHash))
	return hex.EncodeToString(sum[:16])
}

func codeJTI(codeHash string) string {
	sum := sha256.Sum256([]byte("jti:" + codeHash))
	return hex.EncodeToString(sum[:16])
}

// ---- token endpoint ----

// Token handles a token request. authorization is the raw Authorization
// header ("" when absent); p holds the form body parameters.
func (s *Service) Token(ctx context.Context, authorization string, p oauth.Params) (TokenResponse, error) {
	grant := p.Get("grant_type")
	if grant == "" {
		return TokenResponse{}, oauth.InvalidRequest("grant_type is required")
	}
	// Decide support before authenticating so an unsupported grant (including
	// the prohibited password grant) is refused without touching credentials.
	if grant != GrantAuthorizationCode && grant != GrantClientCredentials && grant != GrantRefreshToken && grant != GrantDeviceCode && grant != GrantTokenExchange && grant != GrantJWTBearer {
		return TokenResponse{}, oauth.UnsupportedGrantType("grant_type is not supported")
	}

	client, err := s.authenticateClient(ctx, authorization, p)
	if err != nil {
		return TokenResponse{}, err
	}
	// RFC 9396 is implemented for the code, refresh and client-credentials
	// grants. Elsewhere the parameter is refused rather than ignored, so a
	// client never believes a limit it asked for was applied (token exchange
	// refuses it itself, see tokenExchange).
	if p.Has("authorization_details") && (grant == GrantDeviceCode || grant == GrantJWTBearer) {
		return TokenResponse{}, oauth.InvalidAuthorizationDetails("authorization_details are not supported for this grant type")
	}
	if !grantAllowed(client, grant) {
		return TokenResponse{}, oauth.UnauthorizedClient("client may not use this grant type")
	}
	if oauth.DPoPKey(ctx) != "" {
		// Without a token service there is no JWT to carry cnf, so DPoP
		// cannot be honored. A public client may use DPoP because its
		// refresh tokens are bound to the proof key (RFC 9449 §5, see
		// mintRefreshToken / refreshToken).
		if s.tokens == nil {
			return TokenResponse{}, oauth.InvalidRequest("DPoP is not supported for this client")
		}
	}
	// Record the DPoP proof's jti only now that the client has authenticated
	// and may use this grant (RFC 9449 §11.1 replay handling), so callers that
	// fail earlier cannot consume replay-store capacity.
	if err := oauth.RecordDPoPProof(ctx); err != nil {
		return TokenResponse{}, err
	}

	switch grant {
	case GrantAuthorizationCode:
		return s.redeemCode(ctx, client, p)
	case GrantRefreshToken:
		return s.refreshToken(ctx, client, p)
	case GrantDeviceCode:
		return s.deviceToken(ctx, client, p)
	case GrantTokenExchange:
		return s.tokenExchange(ctx, client, p)
	case GrantJWTBearer:
		return s.jwtBearer(ctx, client, p)
	default:
		return s.clientCredentials(ctx, client, p)
	}
}

func (s *Service) redeemCode(ctx context.Context, client oauth.Client, p oauth.Params) (TokenResponse, error) {
	code := p.Get("code")
	if code == "" {
		return TokenResponse{}, oauth.InvalidRequest("code is required")
	}
	redirectURI := p.Get("redirect_uri")
	if redirectURI == "" {
		return TokenResponse{}, oauth.InvalidRequest("redirect_uri is required")
	}
	// A verifier that is absent or malformed can never match: refuse it before
	// the code is consumed so a broken request does not burn a good code.
	verifier := p.Get("code_verifier")
	if !oauth.ValidCodeVerifier(verifier) {
		return TokenResponse{}, oauth.InvalidGrant("code_verifier is missing or malformed")
	}

	// Atomic one-time redemption. From here on the code is spent whatever the
	// outcome: every further check is a single guess per code.
	now := s.clock.Now()
	rec, err := s.store.AuthCodes().Consume(ctx, hashCode(code), now)
	switch {
	case errors.Is(err, oauth.ErrAlreadyConsumed):
		// RFC 9700 §2.1.1: a replayed code revokes the tokens already issued
		// from it. revokeReplayedCode verifies the request could have redeemed
		// the code before revoking, and combines the derived family/jti with
		// the persisted grant id. A failed revocation is a server error, never
		// a clean invalid_grant.
		if rerr := s.revokeReplayedCode(ctx, client, code, redirectURI, verifier, now); rerr != nil {
			return TokenResponse{}, rerr
		}
		return TokenResponse{}, oauth.InvalidGrant("authorization code is invalid, expired or already used")
	case errors.Is(err, oauth.ErrNotFound):
		// Fabricated code: nothing was issued, so nothing to revoke.
		return TokenResponse{}, oauth.InvalidGrant("authorization code is invalid, expired or already used")
	case err != nil:
		return TokenResponse{}, oauth.ServerError(err)
	}

	if !now.Before(rec.ExpiresAt) {
		return TokenResponse{}, oauth.InvalidGrant("authorization code is invalid, expired or already used")
	}
	if rec.ClientID != client.ID {
		return TokenResponse{}, oauth.InvalidGrant("authorization code was not issued to this client")
	}
	// Exact comparison with the URI used at authorization (RFC 6749 §4.1.3),
	// including a loopback port: no pattern matching on this side.
	if rec.RedirectURI != redirectURI {
		return TokenResponse{}, oauth.InvalidGrant("redirect_uri does not match the authorization request")
	}
	if rec.CodeChallengeMethod != oauth.MethodS256 || !oauth.VerifyS256(rec.CodeChallenge, verifier) {
		return TokenResponse{}, oauth.InvalidGrant("code_verifier does not match the code_challenge")
	}
	// RFC 8707 §2.2: a resource named at the token request must be the one the
	// code was authorized for; the audience never widens at redemption.
	audience, err := s.boundAudience(client, rec.Audience, p.Values("resource"))
	if err != nil {
		return TokenResponse{}, err
	}
	details, err := s.boundAuthorizationDetails(rec.AuthorizationDetails, p.Get("authorization_details"))
	if err != nil {
		return TokenResponse{}, err
	}
	// Read the public sid before minting anything: a store failure must fail
	// the redemption, not silently drop logout correlation. ErrNotFound is
	// tolerated for sessions that predate public sids or were deleted.
	var publicSID string
	if rec.SessionID != "" {
		sessionRec, err := s.store.Sessions().Get(ctx, rec.SessionID)
		switch {
		case errors.Is(err, oauth.ErrNotFound):
			// No public sid to embed; legacy/deleted session.
		case err != nil:
			return TokenResponse{}, oauth.ServerError(err)
		default:
			publicSID = sessionRec.PublicID
		}
	}
	resp, err := s.issueTokensWithStepUp(ctx, client, rec.UserID, rec.Scope, audience, details, grantAllowed(client, GrantRefreshToken), rec.GrantID, codeFamilyID(rec.CodeHash), codeJTI(rec.CodeHash), time.Time{}, true, rec.ACR, rec.AuthTime)
	if err != nil {
		return TokenResponse{}, err
	}
	// OIDC Core 3.1.3.3: an id_token accompanies the response only when the
	// granted scope includes openid. A code issued under a browser session
	// carries its public sid, so the RP can later correlate logout requests.
	if s.tokens != nil && hasScope(rec.Scope, "openid") {
		idt, err := s.tokens.IssueIDToken(ctx, token.IDTokenParams{ClientID: client.ID, Subject: rec.UserID, Nonce: rec.Nonce, SessionID: publicSID, AuthTime: rec.AuthTime, ACR: rec.ACR})
		if err != nil {
			return TokenResponse{}, err
		}
		resp.IDToken = idt
	}
	// Record recipient-only logout bookkeeping last: a client is listed only
	// if every token and signature above succeeded.
	if rec.SessionID != "" {
		if err := s.store.Sessions().RecordClient(ctx, rec.SessionID, client.ID, now); err != nil && !errors.Is(err, oauth.ErrNotFound) {
			return TokenResponse{}, oauth.ServerError(err)
		}
	}
	return resp, nil
}

// revokeReplayedCode ends the grant behind an already-consumed code. Only a
// request that could itself have redeemed the code (same client, redirect URI
// and PKCE verifier) ends the grant; any other request just gets the ordinary
// invalid_grant and leaves the grant untouched.
//
// Two complementary links are revoked in one transaction: the family and jti
// derived from the code hash (works for codes predating grant linkage and
// tombstones a jti not yet persisted, closing the issuance/replay race) and
// the persisted grant id (revokes every access token issued under the grant
// and marks it revoked so later tokens are dead on arrival).
func (s *Service) revokeReplayedCode(ctx context.Context, client oauth.Client, code, redirectURI, verifier string, now time.Time) error {
	codeHash := hashCode(code)
	rec, err := s.store.AuthCodes().GetByHash(ctx, codeHash)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		// A code that never existed issued nothing, so nothing to revoke.
		return nil
	case err != nil:
		return oauth.ServerError(err)
	}
	if rec.ClientID != client.ID || rec.RedirectURI != redirectURI ||
		rec.CodeChallengeMethod != oauth.MethodS256 || !oauth.VerifyS256(rec.CodeChallenge, verifier) {
		return nil
	}
	err = s.store.WithTx(ctx, func(ctx context.Context, tx oauth.Repositories) error {
		if _, err := tx.RefreshTokens().RevokeFamily(ctx, codeFamilyID(codeHash), now); err != nil {
			return err
		}
		if _, err := tx.AccessTokens().Revoke(ctx, codeJTI(codeHash), now); err != nil {
			return err
		}
		if rec.GrantID != "" {
			if _, err := tx.AccessTokens().RevokeByGrant(ctx, rec.GrantID, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return oauth.ServerError(err)
	}
	return nil
}

func hasScope(scope, want string) bool {
	for _, f := range strings.Fields(scope) {
		if f == want {
			return true
		}
	}
	return false
}

func (s *Service) clientCredentials(ctx context.Context, client oauth.Client, p oauth.Params) (TokenResponse, error) {
	if client.Public {
		return TokenResponse{}, oauth.UnauthorizedClient("a public client cannot use the client credentials grant")
	}
	scope, err := validateScope(client, p.Get("scope"))
	if err != nil {
		return TokenResponse{}, err
	}
	// There is no user behind this grant, so the OpenID scope has no meaning
	// here; refusing it keeps UserInfo from vouching for a client identity.
	if hasScope(scope, "openid") {
		return TokenResponse{}, oauth.InvalidScope("the openid scope requires a user")
	}
	// The subject of a machine-to-machine token is the client itself (RFC 9068
	// §2.2); no refresh token is issued for this grant.
	audience, err := s.validateResources(client, p.Values("resource"))
	if err != nil {
		return TokenResponse{}, err
	}
	details, err := s.parseAuthorizationDetails(p.Get("authorization_details"))
	if err != nil {
		return TokenResponse{}, err
	}
	return s.issueTokens(ctx, client, client.ID, scope, audience, details, false, "", "", "", time.Time{}, false)
}

// RefreshPolicy returns the effective refresh-token lifetime bounds enforced
// when issuing and redeeming refresh tokens.
func (s *Service) RefreshPolicy() token.RefreshPolicy {
	return token.RefreshPolicy{TTL: s.refreshTTL, MaxFamilyAge: s.maxFamilyAge}
}

// refreshToken handles grant_type=refresh_token (RFC 6749 §6): authenticates
// the refresh token against the presented client, enforces client binding and
// scope narrowing, then rotates it and mints a replacement pair.
func (s *Service) refreshToken(ctx context.Context, client oauth.Client, p oauth.Params) (TokenResponse, error) {
	raw := p.Get("refresh_token")
	if raw == "" {
		return TokenResponse{}, oauth.InvalidRequest("refresh_token is required")
	}
	hash := hashToken(raw)

	// Read the original record without consuming it so client binding and
	// scope are checked before any rotation (a wrong client or an escalation
	// must not burn the legitimate token).
	rec, err := s.store.RefreshTokens().GetByHash(ctx, hash)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		return TokenResponse{}, oauth.InvalidGrant("refresh token is invalid or expired")
	case err != nil:
		return TokenResponse{}, oauth.ServerError(err)
	}

	// Client binding: the token must belong to the presenting client.
	if rec.ClientID != client.ID {
		return TokenResponse{}, oauth.InvalidGrant("refresh token was not issued to this client")
	}

	// A family has a fixed maximum age counted from its first token; past it
	// the family is revoked and the client must authorize again. Records
	// written before the family start was tracked fall back to the token's own
	// issue time (its expiry minus the token TTL).
	policy := s.RefreshPolicy()
	now := s.clock.Now()
	familyStart := policy.FamilyStart(rec)
	if policy.FamilyExpired(rec, now) {
		if _, err := s.store.RefreshTokens().RevokeFamily(ctx, rec.FamilyID, now); err != nil {
			return TokenResponse{}, oauth.ServerError(err)
		}
		return TokenResponse{}, oauth.InvalidGrant("refresh token is invalid or expired")
	}
	// The per-token lifetime is checked after the family cap, because issuance
	// clamps a token's expiry to the cap: checking it first would turn a
	// rotation at the deadline into a plain expiry that leaves the family live.
	if policy.Expired(rec, now) {
		return TokenResponse{}, oauth.InvalidGrant("refresh token is invalid or expired")
	}

	// Scope narrowing: the requested scope must be a subset of the original.
	scope := rec.Scope
	if requested := p.Get("scope"); requested != "" {
		var err error
		scope, err = narrowScope(rec.Scope, requested)
		if err != nil {
			return TokenResponse{}, err
		}
	}

	// The audience is fixed when the family is created and never widens: a
	// refresh request may repeat it or omit it, nothing else (RFC 8707 §2.2).
	audience, err := s.boundAudience(client, rec.Audience, p.Values("resource"))
	if err != nil {
		return TokenResponse{}, err
	}

	// RFC 9396 §6.2: authorization_details never widen along a family.
	details, err := s.boundAuthorizationDetails(rec.AuthorizationDetails, p.Get("authorization_details"))
	if err != nil {
		return TokenResponse{}, err
	}

	// RFC 9449 §5: a public client's refresh token is bound to the proof key
	// it was issued for. Checked before rotation so a thief with the token
	// but not the key cannot burn the legitimate token. A token with no
	// recorded key (non-DPoP issuance) accepts only a request without a
	// proof, so a stolen unbound token cannot be upgraded onto a new key.
	if client.Public && rec.DPoPJKT != oauth.DPoPKey(ctx) {
		return TokenResponse{}, oauth.InvalidGrant("refresh token is bound to a different DPoP key")
	}

	// Consume (rotate) the presented token within its family. On replay the
	// family is revoked and the grant refused (reuse detection).
	rotated, err := s.rotateRefresh(ctx, hash, rec.FamilyID)
	switch {
	case errors.Is(err, oauth.ErrAlreadyConsumed):
		return TokenResponse{}, oauth.InvalidGrant("refresh token is invalid")
	case err != nil:
		return TokenResponse{}, oauth.ServerError(err)
	}

	// The replacement shares the rotated token's family so a replayed member
	// revokes the whole lineage, including this new token (RFC 6819 §5.2.2.3 /
	// RFC 9700 §2.1.5 cascade revocation).
	// Tokens minted by a rotation stay in the grant of the rotated token. A
	// record that predates grant linking falls back to its family id. The jti
	// is fresh: only the code's own access token is tied to the code hash,
	// and rotated descendants are killed by revoking the family.
	grantID := rotated.GrantID
	if grantID == "" {
		grantID = rotated.FamilyID
	}
	// The replacement access token keeps the resource owner's step-up context
	// (RFC 9470 §2) and never weakens it. A refresh token snapshots the
	// acr/auth_time recorded on its family at issuance, but a later step-up
	// re-authentication raises the owner's assurance; a rotation that reused
	// only the snapshot would keep minting tokens at the pre-step-up (lower)
	// acr indefinitely. So re-derive the owner's *current* step-up context
	// from the highest-assurance live session, and adopt it only when it is a
	// strict upgrade over the family's recorded acr — a newer-live session at a
	// *lower* acr (e.g. a second device logged in at basic after a silver step
	// up) must never downgrade the family. When no live session records a listed
	// acr (logged out, revoked, predates sessions, or a production login that
	// never named one) the family's recorded context is preserved unchanged.
	acr, authTime := rec.ACR, rec.AuthTime
	if rec.UserID != "" {
		if u, err := s.store.Users().GetByID(ctx, rec.UserID); err == nil {
			if liveACR, liveAuthTime, ok, err := s.store.Sessions().LatestStepUpForUser(ctx, u.Username, u.ACRLevels, s.clock.Now()); err != nil {
				return TokenResponse{}, oauth.ServerError(err)
			} else if ok && oauth.ACRRank(u.ACRLevels, liveACR) > oauth.ACRRank(u.ACRLevels, rec.ACR) {
				acr, authTime = liveACR, liveAuthTime
			}
		} else if !errors.Is(err, oauth.ErrNotFound) {
			return TokenResponse{}, oauth.ServerError(err)
		}
	}
	return s.issueTokensWithStepUp(ctx, client, rec.UserID, scope, audience, details, true, grantID, rotated.FamilyID, "", familyStart, true, acr, authTime)
}

// issueTokens mints an access token and, when withRefresh is true, a refresh
// token. grantID links every minted token to its grant (empty starts a new
// grant). familyID, when non-empty, is the rotation family the minted refresh
// token joins; empty mints a fresh family whose id is the grant id. jti, when
// non-empty, is the access token id derived from the grant (so a replay can
// revoke it without extra storage); empty lets token.Service mint one.
// familyStart, when non-zero, is the creation time of the refresh family and
// caps its lifetime; zero starts the cap at issuance. details carries the
// validated RFC 9396 authorization_details JSON. delegated marks a token
// issued on behalf of a resource owner (the RFC 9068 user_delegated claim).
// When the Service has a token.Service it uses it for signed RFC 9068 access
// tokens; otherwise it falls back to the legacy opaque placeholder so the
// pre-lifecycle contract tests keep passing.
func (s *Service) issueTokens(ctx context.Context, client oauth.Client, subject, scope string, audience []string, details string, withRefresh bool, grantID, familyID, jti string, familyStart time.Time, delegated bool) (TokenResponse, error) {
	return s.issueTokensWithStepUp(ctx, client, subject, scope, audience, details, withRefresh, grantID, familyID, jti, familyStart, delegated, "", time.Time{})
}

// issueTokensWithStepUp is issueTokens with RFC 9470 step-up claims carried
// through to the minted access token: acr is the authentication context the
// resource owner authenticated at, authTime is when they did so. Both are
// empty/zero for non-user grants such as client_credentials, which must never
// fabricate an acr or auth_time claim.
func (s *Service) issueTokensWithStepUp(ctx context.Context, client oauth.Client, subject, scope string, audience []string, details string, withRefresh bool, grantID, familyID, jti string, familyStart time.Time, delegated bool, acr string, authTime time.Time) (TokenResponse, error) {
	resp := TokenResponse{TokenType: "Bearer", Scope: scope}
	if details != "" {
		resp.AuthorizationDetails = json.RawMessage(details)
	}
	if grantID == "" {
		var err error
		if grantID, err = s.newGrantID(); err != nil {
			return TokenResponse{}, err
		}
	}

	if s.tokens != nil {
		x5t, err := certBinding(ctx, client, false)
		if err != nil {
			return TokenResponse{}, err
		}
		jkt := oauth.DPoPKey(ctx)
		at, err := s.tokens.Issue(ctx, token.IssueParams{ClientID: client.ID, Subject: subject, Scope: scope, Audience: audience, GrantID: grantID, JKT: jkt, X5tS256: x5t, JTI: jti, UserDelegated: delegated, AuthorizationDetails: details, ACR: acr, AuthTime: authTime})
		if err != nil {
			return TokenResponse{}, err
		}
		resp.AccessToken = at.Value
		resp.TokenType = at.TokenType
		resp.ExpiresIn = int64(at.ExpiresAt.Sub(at.IssuedAt) / time.Second)
	} else {
		raw, err := s.rnd.Bytes(tokenBytes)
		if err != nil {
			return TokenResponse{}, oauth.ServerError(err)
		}
		resp.AccessToken = base64.RawURLEncoding.EncodeToString(raw)
		resp.ExpiresIn = int64(s.tokenTTL / time.Second)
	}

	if withRefresh {
		rt, err := s.mintRefreshToken(ctx, client, subject, scope, audience, details, grantID, familyID, familyStart, acr, authTime)
		if err != nil {
			return TokenResponse{}, err
		}
		resp.RefreshToken = rt
	}
	return resp, nil
}

// mintRefreshToken creates an opaque refresh token and persists only its hash.
// When familyID is non-empty the token joins that existing rotation family
// (used on rotation so a replay revokes the whole lineage); otherwise a fresh
// family is minted whose id is the grant id, so ending the grant (see
// oauth.RevokeGrant) reaches it by that id. familyStart, when non-zero, is the
// family's creation time and caps the token's lifetime; zero starts the cap at
// issuance. details carries the validated RFC 9396 authorization_details JSON.
// acr and authTime carry the resource owner's step-up context along the family
// so a refreshed access token keeps its acr/auth_time claims.
func (s *Service) mintRefreshToken(ctx context.Context, client oauth.Client, userID, scope string, audience []string, details, grantID, familyID string, familyStart time.Time, acr string, authTime time.Time) (string, error) {
	raw, err := s.rnd.Bytes(tokenBytes)
	if err != nil {
		return "", oauth.ServerError(err)
	}
	value := base64.RawURLEncoding.EncodeToString(raw)
	if familyID == "" {
		familyID = grantID
	}
	now := s.clock.Now()
	if familyStart.IsZero() {
		familyStart = now // a new family starts here
	}
	// The per-token TTL and the family cap are independent: the token expires
	// at whichever comes first, so rotation never extends the family.
	expires := now.Add(s.refreshTTL)
	if cap := familyStart.Add(s.maxFamilyAge); cap.Before(expires) {
		expires = cap
	}
	// RFC 9449 §5: bind a public client's refresh token to the proof key of
	// the request. On rotation the presented key already equals the stored
	// one (checked in refreshToken), so the binding carries forward.
	jkt := ""
	if client.Public {
		jkt = oauth.DPoPKey(ctx)
	}
	rec := oauth.RefreshToken{
		TokenHash:            hashToken(value),
		FamilyID:             familyID,
		GrantID:              grantID,
		ClientID:             client.ID,
		DPoPJKT:              jkt,
		UserID:               userID,
		Scope:                scope,
		Audience:             audience,
		AuthorizationDetails: details,
		ExpiresAt:            expires,
		FamilyCreatedAt:      familyStart,
		ACR:                  acr,
		AuthTime:             authTime,
	}
	if err := s.store.RefreshTokens().Create(ctx, rec); err != nil {
		return "", oauth.ServerError(err)
	}
	return value, nil
}

// rotateRefresh consumes a refresh token, revoking its family on replay. It
// delegates to token.Service when present so the service owns replay
// revocation; otherwise it applies the same rule through oauth.RevokeGrant.
func (s *Service) rotateRefresh(ctx context.Context, hash, familyID string) (oauth.RefreshToken, error) {
	if s.tokens != nil {
		return s.tokens.RotateRefresh(ctx, hash, familyID)
	}
	return token.RotateRefreshToken(ctx, s.store, hash, familyID, s.clock.Now())
}

func hashToken(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// ---- client authentication ----

// AuthenticateClient authenticates the caller of a client-authenticated
// endpoint (token, introspection, revocation) using exactly one method and
// enforcing the method the client registered. It is the exported form of the
// token endpoint's authentication used by the token-lifecycle endpoints, which
// need the client identity for owner binding.
func (s *Service) AuthenticateClient(ctx context.Context, authorization string, p oauth.Params) (oauth.Client, error) {
	return s.authenticateClient(ctx, authorization, p)
}

// authenticateClientWithAudiences is authenticateClient with additional
// accepted JWT client-assertion audiences (RFC 9126 §2 at /oauth/par).
func (s *Service) authenticateClientWithAudiences(ctx context.Context, authorization string, p oauth.Params, extraAudiences ...string) (oauth.Client, error) {
	// Failed attempts are counted per presented client id, known or not, and a
	// key over budget is refused before any lookup or hash.
	if id := presentedClientID(authorization, p); id != "" {
		if !s.clientFails.allow(id, s.clock.Now()) {
			return oauth.Client{}, errThrottled
		}
		c, err := s.authenticateClientUnlimited(ctx, authorization, p, extraAudiences...)
		if isInvalidClient(err) {
			s.clientFails.fail(id, s.clock.Now())
		}
		return c, err
	}
	return s.authenticateClientUnlimited(ctx, authorization, p, extraAudiences...)
}

// authenticateClient authenticates the caller of the token endpoint using
// exactly one method, and enforces the method the client registered.
func (s *Service) authenticateClient(ctx context.Context, authorization string, p oauth.Params) (oauth.Client, error) {
	return s.authenticateClientWithAudiences(ctx, authorization, p)
}

// TokenEndpoint is the token endpoint identifier advertised in metadata and
// accepted as a JWT client-assertion audience; it is derived from the issuer
// with any trailing slash trimmed so discovery and verification agree.
func (s *Service) TokenEndpoint() string { return s.tokenEndpoint }

// advertisedTokenEndpoint derives the token endpoint (RFC 8414 §3) from the
// issuer, keeping a caller-supplied value when no issuer is configured.
func advertisedTokenEndpoint(issuer, configured string) string {
	if issuer == "" {
		return configured
	}
	return strings.TrimRight(issuer, "/") + "/oauth/token"
}

// presentedClientID returns the client id the caller presented, if any,
// without validating it.
func presentedClientID(authorization string, p oauth.Params) string {
	if authorization == "" {
		return p.Get("client_id")
	}
	scheme, cred, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	id, _, err := decodeBasic(strings.TrimSpace(cred))
	if err != nil {
		return ""
	}
	return id
}

func (s *Service) authenticateClientUnlimited(ctx context.Context, authorization string, p oauth.Params, extraAudiences ...string) (oauth.Client, error) {
	if authorization != "" {
		return s.authenticateBasic(ctx, authorization, p)
	}

	id := p.Get("client_id")
	if id == "" {
		return oauth.Client{}, invalidClientBody("client authentication is required")
	}
	c, err := s.lookupClient(ctx, id)
	if err != nil {
		return oauth.Client{}, wrapAuthErr(err, false)
	}
	presented := p.Has("client_secret")

	if c.AuthMethod == oauth.MethodTLSClientAuth {
		// RFC 8705 §2.1: the TLS handshake is the authentication; the form
		// carries only client_id. Another credential alongside it is refused.
		if p.Has("client_secret") || p.Has("client_assertion") {
			return oauth.Client{}, oauth.InvalidRequest("multiple client authentication methods")
		}
		if err := s.verifyTLSClientAuth(ctx, c); err != nil {
			return oauth.Client{}, wrapAuthErr(err, false)
		}
		return c, nil
	}
	if c.AuthMethod == MethodPrivateKeyJWT || c.AuthMethod == MethodClientSecretJWT {
		if p.Has("client_secret") {
			return oauth.Client{}, oauth.InvalidRequest("multiple client authentication methods")
		}
		var err error
		if c.AuthMethod == MethodClientSecretJWT {
			err = s.verifyClientSecretJWT(ctx, c, p, extraAudiences...)
		} else {
			err = s.verifyPrivateKeyJWT(ctx, c, p, extraAudiences...)
		}
		if err != nil {
			return oauth.Client{}, wrapAuthErr(err, false)
		}
		return c, nil
	}
	if c.Public {
		// A public client is identified, not authenticated: PKCE is its
		// protection. Presenting a secret is a misconfiguration worth refusing
		// rather than silently ignoring.
		if presented {
			return oauth.Client{}, invalidClientBody("a public client must not present a secret")
		}
		return c, nil
	}
	if c.AuthMethod != MethodPost || !presented {
		return oauth.Client{}, invalidClientBody("client authentication failed")
	}
	if err := s.checkSecret(c, p.Get("client_secret")); err != nil {
		return oauth.Client{}, wrapAuthErr(err, false)
	}
	return c, nil
}

// verifyTLSClientAuth implements RFC 8705 §2.1 tls_client_auth: the request
// must carry a client certificate the HTTP layer verified on the native mTLS
// listener, and its subject must equal the client's registered DN. Every
// failure (no certificate, no registered DN, mismatch) is the same generic
// invalid_client, after the same dummy work as an unknown client, so a caller
// learns nothing about why. A certificate is never matched against any client
// but the one named by client_id.
func (s *Service) verifyTLSClientAuth(ctx context.Context, c oauth.Client) error {
	cert := oauth.ClientCert(ctx)
	if cert == nil || c.TLSClientAuthSubjectDN == "" || !mtls.MatchSubject(c.TLSClientAuthSubjectDN, cert) {
		if err := s.dummyVerify(); err != nil {
			return err
		}
		return errAuthFailed
	}
	return nil
}

// certBinding returns the cnf.x5t#S256 thumbprint to bind an access token to,
// or "" for an ordinary token. Tokens are certificate-bound when the client
// registered tls_client_certificate_bound_access_tokens (RFC 8705 §3.4) or
// force is set (a certificate-bound subject token being exchanged must not be
// downgraded). A certificate-bound token is never minted together with a DPoP
// key, and never without the verified certificate it binds to.
func certBinding(ctx context.Context, client oauth.Client, force bool) (string, error) {
	if !client.TLSClientCertificateBoundAccessTokens && !force {
		return "", nil
	}
	if oauth.DPoPKey(ctx) != "" {
		return "", oauth.InvalidRequest("a certificate-bound token cannot also be DPoP-bound")
	}
	cert := oauth.ClientCert(ctx)
	if cert == nil {
		return "", invalidClientBody("client authentication failed")
	}
	return mtls.Thumbprint(cert), nil
}

func (s *Service) authenticateBasic(ctx context.Context, header string, p oauth.Params) (oauth.Client, error) {
	scheme, cred, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return oauth.Client{}, oauth.InvalidRequest("unsupported Authorization scheme")
	}
	// RFC 6749 §2.3: no more than one authentication method per request.
	if p.Has("client_secret") || p.Has("client_assertion") {
		return oauth.Client{}, oauth.InvalidRequest("multiple client authentication methods")
	}
	id, sec, err := decodeBasic(strings.TrimSpace(cred))
	if err != nil {
		return oauth.Client{}, oauth.InvalidClient("malformed client credentials", true)
	}
	if bodyID := p.Get("client_id"); bodyID != "" && bodyID != id {
		return oauth.Client{}, oauth.InvalidRequest("client_id disagrees with the authenticated client")
	}
	c, err := s.lookupClient(ctx, id)
	if err != nil {
		return oauth.Client{}, wrapAuthErr(err, true)
	}
	if c.Public || c.AuthMethod != MethodBasic || sec == "" {
		return oauth.Client{}, oauth.InvalidClient("client authentication failed", true)
	}
	if err := s.checkSecret(c, sec); err != nil {
		return oauth.Client{}, wrapAuthErr(err, true)
	}
	return c, nil
}

// decodeBasic parses an RFC 7617 credential whose id and secret were
// form-urlencoded before base64 (RFC 6749 §2.3.1).
func decodeBasic(b64 string) (id, sec string, err error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", "", err
	}
	rawID, rawSec, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", "", errors.New("no separator")
	}
	if id, err = url.QueryUnescape(rawID); err != nil {
		return "", "", err
	}
	if sec, err = url.QueryUnescape(rawSec); err != nil {
		return "", "", err
	}
	if id == "" {
		return "", "", errors.New("empty client id")
	}
	return id, sec, nil
}

// errAuthFailed marks an authentication failure that has already been
// decided; wrapAuthErr turns it into the right typed error.
var errAuthFailed = errors.New("authcode: client authentication failed")

func wrapAuthErr(err error, basic bool) error {
	if errors.Is(err, errAuthFailed) {
		if basic {
			return oauth.InvalidClient("client authentication failed", true)
		}
		return invalidClientBody("client authentication failed")
	}
	return err
}

func invalidClientBody(desc string) *oauth.Error {
	return oauth.InvalidClient(desc, false).WithStatus(401)
}

// lookupClient returns the client, or errAuthFailed after burning the time a
// real secret check would take when it does not exist.
func (s *Service) lookupClient(ctx context.Context, id string) (oauth.Client, error) {
	c, err := s.store.Clients().Get(ctx, id)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		if err := s.dummyVerify(); err != nil {
			return oauth.Client{}, err
		}
		return oauth.Client{}, errAuthFailed
	case err != nil:
		return oauth.Client{}, oauth.ServerError(err)
	}
	return c, nil
}

// checkSecret verifies a confidential client's secret. A confidential client
// without a stored hash can never authenticate.
func (s *Service) checkSecret(c oauth.Client, presented string) error {
	if c.SecretHash == "" || presented == "" {
		if err := s.dummyVerify(); err != nil {
			return err
		}
		return errAuthFailed
	}
	ok, err := s.verifyBounded(c.SecretHash, presented)
	if errors.Is(err, errThrottled) {
		return err
	}
	if err != nil {
		return oauth.ServerError(err)
	}
	if !ok {
		return errAuthFailed
	}
	return nil
}

// ---- helpers ----

// minInt returns the smaller of a and b.
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// grantAllowed reports whether the client may use grant. A client that
// registered no grant types gets the RFC 7591 default: authorization_code.
func grantAllowed(c oauth.Client, grant string) bool {
	if len(c.GrantTypes) == 0 {
		return grant == GrantAuthorizationCode
	}
	for _, g := range c.GrantTypes {
		if g == grant {
			return true
		}
	}
	return false
}

// validateScope checks the syntax of each space-delimited scope token (RFC
// 6749 §3.3) and that the client is registered for every one. A client with
// no registered scopes may request none.
func validateScope(c oauth.Client, scope string) (string, error) {
	if scope == "" {
		return "", nil
	}
	allowed := make(map[string]bool, len(c.Scopes))
	for _, sc := range c.Scopes {
		allowed[sc] = true
	}
	for _, tok := range strings.Split(scope, " ") {
		if tok == "" || !validScopeToken(tok) {
			return "", oauth.InvalidScope("malformed scope")
		}
		if !allowed[tok] {
			return "", oauth.InvalidScope("scope is not permitted for this client")
		}
	}
	return scope, nil
}

// defaultAudience is the audience of a token requested without a resource:
// the issuer, which is also what /oauth/userinfo requires.
func (s *Service) defaultAudience() string {
	if s.issuer != "" {
		return s.issuer
	}
	if s.tokens == nil {
		return ""
	}
	return s.tokens.Issuer()
}

// narrowScope validates that every requested scope was already granted to the
// original token. An empty or omitted request returns the original scope.
func narrowScope(original, requested string) (string, error) {
	allowed := make(map[string]bool)
	for _, tok := range strings.Split(original, " ") {
		if tok != "" {
			allowed[tok] = true
		}
	}
	for _, tok := range strings.Split(requested, " ") {
		if tok == "" || !validScopeToken(tok) {
			return "", oauth.InvalidScope("malformed scope")
		}
		if !allowed[tok] {
			return "", oauth.InvalidScope("scope is not permitted")
		}
	}
	return strings.TrimSpace(requested), nil
}

func validScopeToken(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x21 || b > 0x7e || b == '"' || b == '\\' {
			return false
		}
	}
	return true
}

// ---- resource owner ----

// AuthenticateUser verifies a resource owner's username and password.
func (s *Service) AuthenticateUser(ctx context.Context, username, password string) (oauth.User, error) {
	return s.AuthenticateUserFrom(ctx, "", username, password)
}

// AuthenticateUserFrom is AuthenticateUser with the network source of the
// attempt (the connection's remote host; never a forwarded header). Failed
// attempts are counted per presented username and, when source is non-empty,
// per source; a key over budget is refused with temporarily_unavailable
// (HTTP 429) before any hash is computed, whether or not the user exists.
func (s *Service) AuthenticateUserFrom(ctx context.Context, source, username, password string) (oauth.User, error) {
	if username == "" || password == "" {
		return oauth.User{}, ErrInvalidCredentials
	}
	now := s.clock.Now()
	if !s.userFails.allow(username, now) || (source != "" && !s.sourceFails.allow(source, now)) {
		return oauth.User{}, errThrottled
	}
	u, err := s.authenticateUser(ctx, username, password)
	if errors.Is(err, ErrInvalidCredentials) {
		s.userFails.fail(username, now)
		if source != "" {
			s.sourceFails.fail(source, now)
		}
	}
	return u, err
}

func (s *Service) authenticateUser(ctx context.Context, username, password string) (oauth.User, error) {
	u, err := s.store.Users().GetByUsername(ctx, username)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		if err := s.dummyVerify(); err != nil {
			return oauth.User{}, err
		}
		return oauth.User{}, ErrInvalidCredentials
	case err != nil:
		return oauth.User{}, oauth.ServerError(err)
	}
	ok, err := s.verifyBounded(u.PasswordHash, password)
	if errors.Is(err, errThrottled) {
		return oauth.User{}, err
	}
	if err != nil {
		return oauth.User{}, oauth.ServerError(err)
	}
	if !ok {
		return oauth.User{}, ErrInvalidCredentials
	}
	return u, nil
}

// UserByID resolves a user by its stable identifier (a token subject). ok is
// false when no such user exists.
func (s *Service) UserByID(ctx context.Context, id string) (u oauth.User, ok bool, err error) {
	u, err = s.store.Users().GetByID(ctx, id)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		return oauth.User{}, false, nil
	case err != nil:
		return oauth.User{}, false, oauth.ServerError(err)
	}
	return u, true, nil
}

// UserByUsername resolves the user named by a verified session. A user that
// no longer exists is reported as ErrInvalidCredentials so a stale session
// simply sends the browser back to login.
func (s *Service) UserByUsername(ctx context.Context, username string) (oauth.User, error) {
	u, err := s.store.Users().GetByUsername(ctx, username)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		return oauth.User{}, ErrInvalidCredentials
	case err != nil:
		return oauth.User{}, oauth.ServerError(err)
	}
	return u, nil
}
