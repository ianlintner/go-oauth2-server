// Package token implements the token-lifecycle slice of the server: issuing
// RFC 9068 access tokens (signed RS256 "at+jwt" JWTs, persisted for revocation
// and introspection), verifying them, RFC 7662 introspection, RFC 7009
// revocation with owner binding, and refresh-token rotation with family replay
// revocation.
//
// It is independent of HTTP: the server package parses requests and renders the
// results. Every failure is a typed *oauth.Error; storage failures surface as
// server_error without leaking detail. Signature/typ verification is delegated
// to the injected oauth.Verifier (the jwt.Verifier enforces typ="at+jwt" when
// constructed with jwt.WithRequiredType); this service adds the RFC 9068 claim
// validation (issuer, expiry, sub/client_id) and the revocation lookup.
package token

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// DefaultAccessTokenTTL is the lifetime of an issued access token when the
// issue operation does not specify one.
const DefaultAccessTokenTTL = time.Hour

// AccessTokenType is the JOSE typ header for access tokens (RFC 9068 §2.1).
const AccessTokenType = "at+jwt"

// LogoutTokenType is the JOSE typ header of an OIDC Back-Channel Logout
// token (Back-Channel Logout 1.0 §2.4). It is signed with the same RS256
// key set as id_tokens, so the published JWKS verifies it.
const LogoutTokenType = "logout+jwt" // #nosec G101 -- public JOSE typ value, not a credential

// IntrospectionTokenType is the JOSE typ header of an RFC 9701 JWT-secured
// token introspection response. It is signed with the same RS256 key set as
// access tokens, so the published JWKS verifies it.
const IntrospectionTokenType = "token-introspection+jwt"

// LogoutTokenTTL is the validity window of a logout token. Short-lived by
// design: a logout token is a one-shot event notification.
const LogoutTokenTTL = 120 * time.Second

// TokenTypeName is the RFC 6749 §7.1 token_type value for a bearer token.
const TokenTypeName = "Bearer"

// TokenTypeDPoP is the token_type of a DPoP-bound access token (RFC 9449 §5).
const TokenTypeDPoP = "DPoP"

// jtiBytes is the entropy of an access-token jti (128 bits).
const jtiBytes = 16

// Signer signs claim sets and reports its active key id.
type Signer interface {
	oauth.Signer
	Kid() string
}

// KeySet exposes the signing key identity and the published public keys for the
// discovery endpoint (RFC 8414). The jwt.KeySet satisfies it.
type KeySet interface {
	KeyID() string
	HasKeyID(kid string) bool
	PublicJWKS() (json.RawMessage, error)
}

// Config configures a Service.
type Config struct {
	// Issuer is the "iss" claim and must be a non-empty absolute http(s) URL.
	Issuer string

	Signer   Signer
	Verifier oauth.Verifier
	Keys     KeySet

	// IDSigner and IDVerifier sign and verify OIDC id_tokens (typ "JWT") with
	// the same key set. Optional: without them IssueIDToken fails closed.
	IDSigner   Signer
	IDVerifier oauth.Verifier

	// LogoutSigner signs OIDC Back-Channel Logout tokens with typ
	// "logout+jwt" using the published RS256 key set. Optional: without it
	// IssueLogoutToken fails closed.
	LogoutSigner Signer

	// IntrospectionSigner signs RFC 9701 JWT-secured token introspection
	// responses with typ "token-introspection+jwt" using the published RS256
	// key set. Optional: without it IntrospectJWT fails closed.
	IntrospectionSigner Signer

	Store  oauth.Store
	Clock  oauth.Clock
	Random oauth.Random

	// AccessTokenTTL defaults to DefaultAccessTokenTTL when zero.
	AccessTokenTTL time.Duration
}

// Service is the token-lifecycle engine.
type Service struct {
	issuer       string
	signer       Signer
	verifier     oauth.Verifier
	keys         KeySet
	idSigner     Signer
	idVer        oauth.Verifier
	logoutSigner Signer
	introSigner  Signer
	store        oauth.Store
	clock        oauth.Clock
	rnd          oauth.Random
	ttl          time.Duration
}

// New validates cfg and returns a Service. It fails closed when a required
// dependency or an invalid issuer is missing rather than defaulting one.
func New(cfg Config) (*Service, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("token: issuer is required")
	}
	if cfg.Signer == nil || cfg.Verifier == nil || cfg.Keys == nil {
		return nil, errors.New("token: signer, verifier and key set are required")
	}
	if cfg.Store == nil || cfg.Clock == nil || cfg.Random == nil {
		return nil, errors.New("token: store, clock and random source are required")
	}
	if cfg.Signer.Kid() == "" {
		return nil, errors.New("token: signer key id is empty")
	}
	s := &Service{
		issuer:       cfg.Issuer,
		signer:       cfg.Signer,
		verifier:     cfg.Verifier,
		keys:         cfg.Keys,
		idSigner:     cfg.IDSigner,
		idVer:        cfg.IDVerifier,
		logoutSigner: cfg.LogoutSigner,
		introSigner:  cfg.IntrospectionSigner,
		store:        cfg.Store,
		clock:        cfg.Clock,
		rnd:          cfg.Random,
		ttl:          cfg.AccessTokenTTL,
	}
	if s.ttl <= 0 {
		s.ttl = DefaultAccessTokenTTL
	}
	return s, nil
}

// IssueParams names the subject and scope of an access token.
type IssueParams struct {
	ClientID string
	Subject  string // the resource-owner id, used as the "sub" claim
	Scope    string // space-separated scopes

	// GrantID links the token to the grant that produced it, so revoking the
	// grant revokes the token. Empty leaves the token unlinked.
	GrantID string

	// Audience lists the resource servers the token is intended for (the
	// "aud" claim, RFC 9068 §2.2). It must not be empty: Issue never mints an
	// audience-less token.
	Audience []string

	// JKT, when set, binds the token to the DPoP proof key with this RFC 7638
	// thumbprint through a cnf.jkt claim (RFC 9449 §6.1) and makes the token
	// type DPoP. Empty mints an ordinary bearer token.
	JKT string

	// X5tS256, when set, binds the token to the client certificate with this
	// RFC 8705 §3.1 thumbprint through cnf.x5t#S256. The token type stays
	// Bearer. It is mutually exclusive with JKT: a token carries exactly one
	// confirmation method.
	X5tS256 string

	// UserDelegated marks a token issued on behalf of a resource owner (a
	// grant that authenticated a user). It is recorded as a signed claim so a
	// resource can tell user tokens from machine tokens without inferring it
	// from the subject, since user and client ids may coincide.
	UserDelegated bool

	// Act, when set, is the RFC 8693 §4.1 actor claim: the delegation chain
	// of parties acting on the subject's behalf, each level an object with
	// string "sub" and "iss" and optionally a nested "act". Callers build it;
	// Issue validates its shape and bounds its depth before signing it.
	Act map[string]any

	// AuthorizationDetails, when set, is a validated RFC 9396 JSON array
	// carried as the authorization_details claim (RFC 9396 §9.1).
	AuthorizationDetails string

	ACR      string
	AuthTime time.Time

	// JTI, when set, is used as the token's unique id instead of a random
	// one. The caller must guarantee it is unique (Issue fails on a
	// collision); it exists so an issuer can derive the id from the grant
	// that produced the token and revoke it later without extra storage.
	JTI string
}

// AccessToken is an issued access token: the signed JWT value plus the
// lifecycle metadata needed by the caller and the persisted record.
type AccessToken struct {
	Value     string
	TokenType string
	JTI       string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Scope     string
	Audience  []string
}

// Issue mints an access token: it generates a jti, signs the RFC 9068 claim
// set with the server key (iss, sub, client_id, jti, iat, exp, scope and kid),
// and persists the jti and lifecycle metadata so the token can be revoked and
// introspected.
func (s *Service) Issue(ctx context.Context, p IssueParams) (AccessToken, error) {
	if p.ClientID == "" {
		return AccessToken{}, oauth.InvalidRequest("client_id is required")
	}
	if p.Subject == "" {
		return AccessToken{}, oauth.InvalidRequest("subject is required")
	}
	if len(p.Audience) == 0 {
		return AccessToken{}, oauth.ServerError(errNoAudience)
	}
	for _, a := range p.Audience {
		if a == "" {
			return AccessToken{}, oauth.ServerError(errNoAudience)
		}
	}

	jti := p.JTI
	if jti == "" {
		raw, err := s.rnd.Bytes(jtiBytes)
		if err != nil {
			return AccessToken{}, oauth.ServerError(err)
		}
		jti = hex.EncodeToString(raw)
	}

	now := s.clock.Now()
	exp := now.Add(s.ttl)

	claims := map[string]any{
		"iss":       s.issuer,
		"sub":       p.Subject,
		"client_id": p.ClientID,
		"jti":       jti,
		"iat":       now.Unix(),
		"exp":       exp.Unix(),
		"scope":     p.Scope,
		"kid":       s.signer.Kid(),
	}
	if len(p.Audience) == 1 {
		// RFC 7519 §4.1.3: a single audience may be a plain string.
		claims["aud"] = p.Audience[0]
	} else {
		claims["aud"] = p.Audience
	}
	if p.UserDelegated {
		claims["user_delegated"] = true
	}
	tokenType := TokenTypeName
	switch {
	case p.JKT != "" && p.X5tS256 != "":
		return AccessToken{}, oauth.ServerError(errors.New("token: refusing to bind a token to both a DPoP key and a certificate"))
	case p.JKT != "":
		claims["cnf"] = map[string]any{"jkt": p.JKT}
		tokenType = TokenTypeDPoP
	case p.X5tS256 != "":
		claims["cnf"] = map[string]any{"x5t#S256": p.X5tS256}
	}
	if p.Act != nil {
		if _, ok := actDepth(p.Act); !ok {
			return AccessToken{}, oauth.ServerError(errors.New("token: malformed act claim"))
		}
		claims["act"] = p.Act
	}
	if p.AuthorizationDetails != "" {
		var details []any
		if err := json.Unmarshal([]byte(p.AuthorizationDetails), &details); err != nil || len(details) == 0 {
			return AccessToken{}, oauth.ServerError(errors.New("token: malformed authorization_details"))
		}
		claims["authorization_details"] = details
	}
	if p.ACR != "" {
		claims["acr"] = p.ACR
	}
	if !p.AuthTime.IsZero() {
		claims["auth_time"] = p.AuthTime.Unix()
	}
	value, err := s.signer.Sign(ctx, claims)
	if err != nil {
		return AccessToken{}, oauth.ServerError(err)
	}

	rec := oauth.AccessToken{
		JTI:       jti,
		GrantID:   p.GrantID,
		ClientID:  p.ClientID,
		UserID:    p.Subject,
		Scope:     p.Scope,
		IssuedAt:  now,
		ExpiresAt: exp,
	}
	if err := s.store.AccessTokens().Create(ctx, rec); err != nil {
		return AccessToken{}, oauth.ServerError(err)
	}

	return AccessToken{
		Value:     value,
		TokenType: tokenType,
		JTI:       jti,
		IssuedAt:  now,
		ExpiresAt: exp,
		Scope:     p.Scope,
		Audience:  append([]string(nil), p.Audience...),
	}, nil
}

// Issuer returns the issuer identifier placed in the "iss" claim; it is also
// the audience of tokens meant for the server's own resource endpoints.
func (s *Service) Issuer() string { return s.issuer }

// TokenInfo is the RFC 7662 introspection result. ExpiresAt/IssuedAt are Unix
// seconds; they are zero when unknown (an inactive token).
type TokenInfo struct {
	Active    bool
	Scope     string
	ClientID  string
	Username  string
	Sub       string
	TokenType string
	JTI       string
	Issuer    string
	// Audience is the token's "aud" claim as a list.
	Audience  []string
	ExpiresAt int64
	IssuedAt  int64
	// JKT is the DPoP proof-key thumbprint the token is bound to, or empty.
	JKT string
	// X5tS256 is the cnf.x5t#S256 certificate thumbprint the token is bound
	// to (RFC 8705 §3.1), or empty.
	X5tS256 string
	// Act is the RFC 8693 §4.1 delegation chain, or nil.
	Act map[string]any
	// AuthorizationDetails is the RFC 9396 §9.2 authorization_details array,
	// or nil.
	AuthorizationDetails []any
	ACR                  string
	AuthTime             time.Time
}

// VerifiedToken is the identity carried by a validated access token, for a
// resource server that verified a presented bearer token (RFC 6750/RFC 9068).
type VerifiedToken struct {
	ClientID string
	Subject  string
	Scope    string
	JTI      string
	// Audience is the token's "aud" claim; a resource server must check that
	// it names itself.
	Audience []string
	// JKT is the cnf.jkt binding; non-empty means the token is DPoP-bound and
	// must be presented with a matching proof, never as a bare Bearer.
	JKT string
	// X5tS256 is the cnf.x5t#S256 binding; non-empty means the token is
	// certificate-bound and must be presented over mutual TLS with that
	// certificate, never as a bare Bearer.
	X5tS256 string
	// UserDelegated is true when the signed token records that it was issued
	// on behalf of a user. Tokens minted before the claim existed report false.
	UserDelegated bool

	// Act is the RFC 8693 §4.1 delegation chain the token carries, or nil.
	Act map[string]any

	ACR      string
	AuthTime time.Time
}

// MaxActDepth bounds how deeply a verified act claim may nest. It is a parse
// guard, far above any delegation depth the exchange grant allows.
const MaxActDepth = 64

// actDepth validates an act chain (every level an object with non-empty
// string sub and iss; nested act an object) and returns its depth. It is
// iterative so attacker-shaped nesting cannot exhaust the stack.
func actDepth(act map[string]any) (int, bool) {
	depth := 0
	for level := act; level != nil; {
		depth++
		if depth > MaxActDepth {
			return 0, false
		}
		if sub, _ := level["sub"].(string); sub == "" {
			return 0, false
		}
		if iss, _ := level["iss"].(string); iss == "" {
			return 0, false
		}
		inner, present := level["act"]
		if !present || inner == nil {
			break
		}
		next, ok := inner.(map[string]any)
		if !ok {
			return 0, false
		}
		level = next
	}
	return depth, true
}

// ActDepth returns the number of levels in an act chain (0 for none), and
// false when the chain is malformed.
func ActDepth(act map[string]any) (int, bool) {
	if act == nil {
		return 0, true
	}
	return actDepth(act)
}

// claims is the validated RFC 9068 claim set.
type claims struct {
	Issuer    string
	Subject   string
	ClientID  string
	JTI       string
	Scope     string
	Audience  []string
	JKT       string
	X5tS256   string
	Delegated bool
	Act       map[string]any
	Details   []any
	IssuedAt  time.Time
	Expires   time.Time
	ACR       string
	AuthTime  time.Time
}

var errInvalidToken = errors.New("token: invalid access token")

var errNoAudience = errors.New("token: refusing to issue an access token without an audience")

// resolve verifies the token's signature and typ (via the injected verifier)
// and validates the RFC 9068 claims against this service's issuer and clock. It
// returns the claims and the persisted token metadata is left to the caller,
// which decides whether an inactive/absent record means "inactive" (introspect)
// or "invalid" (verify).
func (s *Service) resolve(ctx context.Context, token string) (claims, error) {
	if token == "" {
		return claims{}, errInvalidToken
	}
	m, err := s.verifier.Verify(ctx, token)
	if err != nil {
		return claims{}, errInvalidToken
	}

	c := claims{}
	// iss must equal this server's issuer.
	if iss, _ := m["iss"].(string); iss != s.issuer {
		return claims{}, errInvalidToken
	}
	c.Issuer = s.issuer

	sub, _ := m["sub"].(string)
	if sub == "" {
		return claims{}, errInvalidToken
	}
	c.Subject = sub

	cid, _ := m["client_id"].(string)
	if cid == "" {
		return claims{}, errInvalidToken
	}
	c.ClientID = cid

	jti, _ := m["jti"].(string)
	if jti == "" {
		return claims{}, errInvalidToken
	}
	c.JTI = jti

	c.Scope, _ = m["scope"].(string)

	// aud is REQUIRED (RFC 9068 §2.2): a string or a non-empty array of
	// non-empty strings. A token without one is not one this server minted.
	aud, ok := audClaim(m["aud"])
	if !ok {
		return claims{}, errInvalidToken
	}
	c.Audience = aud

	// Sender constraint. A token carries exactly one confirmation method this
	// server mints: a non-empty string jkt (RFC 9449) or a non-empty string
	// x5t#S256 (RFC 8705). Anything else (neither, both, extra members, a
	// non-string or empty value) is refused rather than read as "unbound":
	// treating an unknown confirmation method as absent would downgrade it to
	// a bearer.
	if raw, present := m["cnf"]; present {
		cnf, _ := raw.(map[string]any)
		if len(cnf) != 1 {
			return claims{}, errInvalidToken
		}
		if v, ok := cnf["jkt"]; ok {
			jkt, _ := v.(string)
			if jkt == "" {
				return claims{}, errInvalidToken
			}
			c.JKT = jkt
		} else if v, ok := cnf["x5t#S256"]; ok {
			x5t, _ := v.(string)
			if x5t == "" {
				return claims{}, errInvalidToken
			}
			c.X5tS256 = x5t
		} else {
			return claims{}, errInvalidToken
		}
	}

	c.Delegated, _ = m["user_delegated"].(bool)

	// act, when present, must be a well-formed delegation chain: this server
	// only ever signs one, so anything else is not a token it minted.
	if raw, present := m["act"]; present {
		act, ok := raw.(map[string]any)
		if !ok {
			return claims{}, errInvalidToken
		}
		if _, ok := actDepth(act); !ok {
			return claims{}, errInvalidToken
		}
		c.Act = act
	}

	// authorization_details, when present, is the non-empty array this
	// server signed (RFC 9396 §9.1).
	if raw, present := m["authorization_details"]; present {
		details, ok := raw.([]any)
		if !ok || len(details) == 0 {
			return claims{}, errInvalidToken
		}
		c.Details = details
	}

	if raw, present := m["acr"]; present {
		acr, ok := raw.(string)
		if !ok || acr == "" {
			return claims{}, errInvalidToken
		}
		c.ACR = acr
	}

	if raw, present := m["auth_time"]; present {
		at, ok := numClaim(raw)
		if !ok {
			return claims{}, errInvalidToken
		}
		c.AuthTime = time.Unix(at, 0)
	}

	iat, ok := numClaim(m["iat"])
	if !ok {
		return claims{}, errInvalidToken
	}
	c.IssuedAt = time.Unix(iat, 0)

	exp, ok := numClaim(m["exp"])
	if !ok {
		return claims{}, errInvalidToken
	}
	c.Expires = time.Unix(exp, 0)

	// Expiry is strict: a token valid exactly until now is already expired.
	if !s.clock.Now().Before(c.Expires) {
		return claims{}, errInvalidToken
	}

	// The kid claim, when present, must name a live key (active or in grace).
	// (The signature was already checked against the correct key by the verifier.)
	if kid, ok := m["kid"].(string); ok && s.keys != nil && !s.keys.HasKeyID(kid) {
		return claims{}, errInvalidToken
	}

	return c, nil
}

// audClaim reads an RFC 7519 §4.1.3 audience: a non-empty string or a non-empty
// array of non-empty strings.
func audClaim(v any) ([]string, bool) {
	switch a := v.(type) {
	case string:
		if a == "" {
			return nil, false
		}
		return []string{a}, true
	case []any:
		if len(a) == 0 {
			return nil, false
		}
		out := make([]string, 0, len(a))
		for _, e := range a {
			str, ok := e.(string)
			if !ok || str == "" {
				return nil, false
			}
			out = append(out, str)
		}
		return out, true
	}
	return nil, false
}

// numClaim reads an integer-valued JWT numeric claim (JSON numbers decode as
// float64 through the verifier).
func numClaim(v any) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f < 0 {
		return 0, false
	}
	return int64(f), true
}

// VerifyAccessToken validates a presented bearer token and returns its
// identity. Any failure (bad signature, wrong typ/issuer, expired, revoked, or
// unknown) is an error; the HTTP layer maps it to invalid_token (RFC 6750).
func (s *Service) VerifyAccessToken(ctx context.Context, token string) (VerifiedToken, error) {
	c, err := s.resolve(ctx, token)
	if err != nil {
		return VerifiedToken{}, oauth.InvalidToken("the access token is invalid, expired or revoked")
	}
	rec, err := s.store.AccessTokens().GetByJTI(ctx, c.JTI)
	if err != nil || !rec.RevokedAt.IsZero() {
		return VerifiedToken{}, oauth.InvalidToken("the access token is invalid, expired or revoked")
	}
	return VerifiedToken{
		ClientID:      c.ClientID,
		Subject:       c.Subject,
		Scope:         c.Scope,
		Audience:      c.Audience,
		JTI:           c.JTI,
		JKT:           c.JKT,
		X5tS256:       c.X5tS256,
		UserDelegated: c.Delegated,
		Act:           c.Act,
		ACR:           c.ACR,
		AuthTime:      c.AuthTime,
	}, nil
}

// Introspect reports the RFC 7662 state of a token. It never fails on an
// unknown, expired, revoked or malformed token: those are all "inactive"
// (active=false), per RFC 7662 §2.2. A storage error still surfaces.
func (s *Service) Introspect(ctx context.Context, token string) (TokenInfo, error) {
	inactive := TokenInfo{Active: false}

	c, err := s.resolve(ctx, token)
	if err != nil {
		return inactive, nil
	}
	rec, err := s.store.AccessTokens().GetByJTI(ctx, c.JTI)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		return inactive, nil
	case err != nil:
		return inactive, oauth.ServerError(err)
	}

	active := rec.RevokedAt.IsZero() && s.clock.Now().Before(rec.ExpiresAt)
	if !active {
		return inactive, nil
	}

	tokenType := TokenTypeName
	if c.JKT != "" {
		tokenType = TokenTypeDPoP
	}
	return TokenInfo{
		Active:               true,
		Scope:                rec.Scope,
		ClientID:             rec.ClientID,
		Username:             rec.UserID,
		Sub:                  rec.UserID,
		TokenType:            tokenType,
		JKT:                  c.JKT,
		X5tS256:              c.X5tS256,
		Act:                  c.Act,
		AuthorizationDetails: c.Details,
		ACR:                  c.ACR,
		AuthTime:             c.AuthTime,
		JTI:                  rec.JTI,
		Issuer:               s.issuer,
		Audience:             c.Audience,
		ExpiresAt:            rec.ExpiresAt.Unix(),
		IssuedAt:             rec.IssuedAt.Unix(),
	}, nil
}

// Revoke revokes a token on behalf of clientID (RFC 7009). The token may be an
// access token (a signed JWT resolved by its jti) or a refresh token (an opaque
// value looked up by its SHA-256 hash, then revoking its whole rotation family).
// tokenTypeHint is only a hint (RFC 7009 §2.1): the caller still searches the
// token by both shapes, so a mismatched hint never hides a token that exists in
// the other family. Owner binding: only the client that holds the token may
// revoke it. A wrong owner, an unknown token, or a malformed token is not an
// error and not a revoke — the endpoint still answers 200 (RFC 7009 §2.1
// forbids leaking whether the token belonged to another client).
func (s *Service) Revoke(ctx context.Context, tokenValue, clientID, tokenTypeHint string) error {
	// Refresh-token path: opaque value looked up by hash, revoking its family.
	// A refresh token is never a JWT, so this lookup is tried for every value
	// regardless of the hint (a wrong access_token hint must still find it).
	if rec, err := s.store.RefreshTokens().GetByHash(ctx, hashRefresh(tokenValue)); err == nil {
		if clientID != "" && rec.ClientID == clientID {
			// Revoking a refresh token ends its grant: the family and every
			// access token issued under it. A record that predates grant
			// linking falls back to its family id.
			grantID := rec.GrantID
			if grantID == "" {
				grantID = rec.FamilyID
			}
			if rerr := oauth.RevokeGrant(ctx, s.store, rec.FamilyID, grantID, s.clock.Now()); rerr != nil {
				return oauth.ServerError(rerr)
			}
		}
		// Unknown family is not an error; wrong owner is not an error and not a
		// revoke. Either way the endpoint answers 200 without leaking existence.
		return nil
	} else if !errors.Is(err, oauth.ErrNotFound) {
		return oauth.ServerError(err)
	}

	// Access-token path: resolve the JWT and revoke by jti.
	c, err := s.resolve(ctx, tokenValue)
	if err != nil {
		return nil
	}
	if clientID == "" || c.ClientID != clientID {
		return nil
	}
	_, err = s.store.AccessTokens().Revoke(ctx, c.JTI, s.clock.Now())
	if errors.Is(err, oauth.ErrNotFound) {
		return nil
	}
	if err != nil {
		return oauth.ServerError(err)
	}
	return nil
}

// hashRefresh is the SHA-256 (hex) of a refresh-token value, matching the hash
// the issuing flow (authcode.mintRefreshToken) persists, so a presented value
// resolves to its stored record.
func hashRefresh(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// RotateRefresh rotates a refresh token within a known family. On replay
// (ErrAlreadyConsumed) it ends the grant — the refresh family and every access
// token issued under it — and returns ErrAlreadyConsumed so the caller still
// refuses the grant. If ending the grant fails, that failure is returned as a
// server error instead, so it is never mistaken for a handled replay. Other
// storage errors are surfaced directly.
func (s *Service) RotateRefresh(ctx context.Context, tokenHash, familyID string) (oauth.RefreshToken, error) {
	t, err := RotateRefreshToken(ctx, s.store, tokenHash, familyID, s.clock.Now())
	if err != nil && !errors.Is(err, oauth.ErrAlreadyConsumed) {
		return oauth.RefreshToken{}, oauth.ServerError(err)
	}
	return t, err
}

// RotateRefreshToken rotates a refresh token and, on replay, ends the grant it
// belongs to (see oauth.RevokeGrant). It returns oauth.ErrAlreadyConsumed when
// the replay was handled, and any other error (including a failed revocation)
// as-is for the caller to report.
func RotateRefreshToken(ctx context.Context, store oauth.Store, tokenHash, familyID string, now time.Time) (oauth.RefreshToken, error) {
	t, err := store.RefreshTokens().Rotate(ctx, tokenHash, now)
	if !errors.Is(err, oauth.ErrAlreadyConsumed) {
		return t, err
	}
	if familyID == "" {
		return oauth.RefreshToken{}, err
	}
	// The grant id comes from the replayed record; legacy records fall back to
	// their family id.
	grantID := familyID
	if rec, gerr := store.RefreshTokens().GetByHash(ctx, tokenHash); gerr == nil && rec.GrantID != "" {
		grantID = rec.GrantID
	} else if gerr != nil && !errors.Is(gerr, oauth.ErrNotFound) {
		return oauth.RefreshToken{}, gerr
	}
	if rerr := oauth.RevokeGrant(ctx, store, familyID, grantID, now); rerr != nil {
		return oauth.RefreshToken{}, fmt.Errorf("token: revoke grant after refresh replay: %w", rerr)
	}
	return oauth.RefreshToken{}, err
}

// JWKS returns the published public signing keys as raw JSON (RFC 7517),
// for the discovery endpoint (RFC 8414).
func (s *Service) JWKS() (json.RawMessage, error) {
	if s.keys == nil {
		return nil, fmt.Errorf("token: no key set configured")
	}
	return s.keys.PublicJWKS()
}

// IDTokenParams names the subject, audience client and nonce of an id_token.
type IDTokenParams struct {
	ClientID string
	Subject  string
	Nonce    string // echoed verbatim when non-empty (OIDC Core 3.1.3.6)
	// SessionID is the public OIDC sid of the login session; included as the
	// sid claim when non-empty (OIDC Core 2, Front/Back-Channel Logout).
	SessionID string
	// AuthTime is the resource owner's authentication time (Unix seconds);
	// included as the auth_time claim when non-zero (OIDC Core §2, §3.1.2.1).
	// A zero value (non-browser grant, or a session that predates tracking)
	// means no claim — never invent a value.
	AuthTime time.Time
	ACR      string
}

// IssueIDToken signs an OIDC Core 2 id_token: iss, sub, aud, iat, exp and,
// when the authorization request carried one, the nonce.
func (s *Service) IssueIDToken(ctx context.Context, p IDTokenParams) (string, error) {
	if s.idSigner == nil {
		return "", oauth.ServerError(errors.New("token: id_token signer not configured"))
	}
	if p.ClientID == "" || p.Subject == "" {
		return "", oauth.InvalidRequest("client and subject are required")
	}
	now := s.clock.Now()
	claims := map[string]any{
		"iss": s.issuer,
		"sub": p.Subject,
		"aud": p.ClientID,
		"iat": now.Unix(),
		"exp": now.Add(s.ttl).Unix(),
	}
	if p.Nonce != "" {
		claims["nonce"] = p.Nonce
	}
	if p.SessionID != "" {
		claims["sid"] = p.SessionID
	}
	if !p.AuthTime.IsZero() {
		claims["auth_time"] = p.AuthTime.Unix()
	}
	if p.ACR != "" {
		claims["acr"] = p.ACR
	}
	idt, err := s.idSigner.Sign(ctx, claims)
	if err != nil {
		return "", oauth.ServerError(err)
	}
	return idt, nil
}

// VerifyIDTokenHint validates the signature of an id_token_hint and returns
// its claims. Expiry is deliberately not enforced (RP-Initiated Logout 2).
func (s *Service) VerifyIDTokenHint(ctx context.Context, idt string) (map[string]any, error) {
	if s.idVer == nil {
		return nil, oauth.ServerError(errors.New("token: id_token verifier not configured"))
	}
	claims, err := s.idVer.Verify(ctx, idt)
	if err != nil {
		return nil, oauth.InvalidRequest("id_token_hint is invalid")
	}
	if iss, _ := claims["iss"].(string); iss != s.issuer {
		return nil, oauth.InvalidRequest("id_token_hint issuer mismatch")
	}
	return claims, nil
}

// IssueLogoutToken signs an OIDC Back-Channel Logout token with the same
// RS256 key set as id_tokens, but with JOSE typ "logout+jwt". The claims are
// iss, aud, iat, exp (short window), jti, the mandatory events object and sub;
// sid only when supplied. A logout token NEVER carries nonce (§2.4).
func (s *Service) IssueLogoutToken(ctx context.Context, p oauth.LogoutTokenParams) (string, error) {
	if s.logoutSigner == nil {
		return "", oauth.ServerError(errors.New("token: logout signer not configured"))
	}
	if p.ClientID == "" || p.Subject == "" {
		return "", oauth.ServerError(errors.New("token: logout token requires client and subject"))
	}
	raw, err := s.rnd.Bytes(jtiBytes)
	if err != nil {
		return "", oauth.ServerError(fmt.Errorf("token: logout jti: %w", err))
	}
	now := s.clock.Now()
	claims := map[string]any{
		"iss": s.issuer,
		"aud": p.ClientID,
		"iat": now.Unix(),
		"exp": now.Add(LogoutTokenTTL).Unix(),
		"jti": hex.EncodeToString(raw),
		"events": map[string]any{
			"http://schemas.openid.net/event/backchannel-logout": map[string]any{},
		},
		"sub": p.Subject,
	}
	if p.SessionID != "" {
		claims["sid"] = p.SessionID
	}
	rawJWT, err := s.logoutSigner.Sign(ctx, claims)
	if err != nil {
		return "", oauth.ServerError(err)
	}
	return rawJWT, nil
}
