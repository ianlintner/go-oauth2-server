package authcode

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// Client assertion type from RFC 7523 §2.2.
const clientAssertionTypeJWT = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

var assertionAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.PS256}

func (s *Service) clientSource(ctx context.Context, c oauth.Client) (jwtassert.Source, error) {
	if c.JWKS != "" {
		return jwtassert.StaticSourceFromJSON(c.JWKS)
	}
	if c.JWKSURI != "" {
		if s.jwksCache == nil {
			return nil, oauth.InvalidClient("jwks_uri is not supported in this context (no JWKS cache available)", false)
		}
		return &jwtassert.CachedSource{Cache: s.jwksCache, URI: c.JWKSURI}, nil
	}
	return nil, oauth.InvalidClient("client has no verification keys", false)
}

func (s *Service) verifyPrivateKeyJWT(ctx context.Context, c oauth.Client, p oauth.Params, extraAudiences ...string) error {
	assertion := p.Get("client_assertion")
	if got := p.Get("client_assertion_type"); got != clientAssertionTypeJWT || assertion == "" {
		return invalidClientBody("client assertion is required")
	}
	source, err := s.clientSource(ctx, c)
	if err != nil {
		return err
	}
	res, err := jwtassert.Verify(ctx, assertion, source, assertionAlgorithms, s.clock.Now())
	if err != nil {
		return invalidClientBody("client assertion validation failed")
	}
	iss, _ := jwtassert.StringClaim(res.Claims, "iss")
	sub, _ := jwtassert.StringClaim(res.Claims, "sub")
	if iss != c.ID || sub != c.ID {
		return invalidClientBody("client assertion iss and sub must be the client_id")
	}
	if !s.acceptedClientAssertionAudience(res.Claims, extraAudiences...) {
		return invalidClientBody("client assertion audience is not accepted")
	}
	jti, _ := jwtassert.StringClaim(res.Claims, "jti")
	exp, _ := jwtassert.NumberClaim(res.Claims, "exp")
	if err := s.store.JWTReplays().InsertIfAbsent(ctx,
		"client:"+c.ID, jti, s.clock.Now(), time.Unix(exp, 0)); err != nil {
		return invalidClientBody("client assertion jti has already been used")
	}
	return nil
}

// acceptedClientAssertionAudience checks the assertion against the issuer,
// token endpoint and any endpoint-specific extra audience. Empty candidates
// are skipped: jwtassert.HasAudience matches a literal empty aud claim, which
// must never authenticate a client.
func (s *Service) acceptedClientAssertionAudience(claims map[string]any, extra ...string) bool {
	if s.tokenEndpoint != "" && jwtassert.HasAudience(claims, s.tokenEndpoint) {
		return true
	}
	if s.issuer != "" && jwtassert.HasAudience(claims, s.issuer) {
		return true
	}
	for _, cand := range extra {
		if cand != "" && jwtassert.HasAudience(claims, cand) {
			return true
		}
	}
	return false
}

func (s *Service) jwtBearer(ctx context.Context, client oauth.Client, p oauth.Params) (TokenResponse, error) {
	assertion := p.Get("assertion")
	if assertion == "" {
		return TokenResponse{}, oauth.InvalidRequest("assertion is required")
	}
	issuers, err := s.store.TrustedIssuers().List(ctx)
	if err != nil {
		return TokenResponse{}, oauth.ServerError(fmt.Errorf("load trusted issuers: %w", err))
	}
	// Resolve the issuer from the assertion's unverified `iss` claim: the
	// signature is proven later against the matching trusted issuer's JWKS,
	// so the untrusted value is safe to use as a registry lookup key only.
	if s.jwksCache == nil {
		return TokenResponse{}, oauth.ServerError(errors.New("JWKS cache is not configured"))
	}
	var issuer *oauth.TrustedIssuer
	for i := range issuers {
		candidate := &issuers[i]
		if candidate.Enabled && jwtassert.AssertionIssuer(assertion, candidate.Issuer) {
			issuer = candidate
			break
		}
	}
	if issuer == nil {
		return TokenResponse{}, oauth.InvalidGrant("assertion issuer is not trusted")
	}
	if !issuer.AllowsClient(client.ID) {
		return TokenResponse{}, oauth.InvalidGrant("client is not allowed by the trusted issuer")
	}
	source := &jwtassert.CachedSource{Cache: s.jwksCache, URI: issuer.JWKSURI}
	res, err := jwtassert.Verify(ctx, assertion, source, assertionAlgorithms, s.clock.Now())
	if err != nil {
		return TokenResponse{}, oauth.InvalidGrant("assertion validation failed")
	}
	iss, _ := jwtassert.StringClaim(res.Claims, "iss")
	if iss != issuer.Issuer {
		return TokenResponse{}, oauth.InvalidGrant("assertion issuer is not trusted")
	}
	if !jwtassert.AcceptedAudience(res.Claims, issuer.AllowedAudiences, s.tokenEndpoint, s.issuer) {
		return TokenResponse{}, oauth.InvalidGrant("assertion audience is not accepted")
	}
	jti, _ := jwtassert.StringClaim(res.Claims, "jti")
	exp, _ := jwtassert.NumberClaim(res.Claims, "exp")
	if err := s.store.JWTReplays().InsertIfAbsent(ctx,
		"jwt-bearer:"+issuer.ID, jti, s.clock.Now(), time.Unix(exp, 0)); err != nil {
		return TokenResponse{}, oauth.InvalidGrant("assertion jti has already been used")
	}
	user, err := s.resolveAssertionSubject(ctx, issuer, res.Claims)
	if err != nil {
		return TokenResponse{}, err
	}
	scope := p.Get("scope")
	if scope == "" {
		scope = strings.Join(user.Scopes, " ")
	}
	scope, err = validateScope(client, scope)
	if err != nil {
		return TokenResponse{}, err
	}
	// Issue against the same resource resolver as the other grants: without
	// it the token service refuses to mint an audience-less access token.
	audience, err := s.validateResources(client, p.Values("resource"))
	if err != nil {
		return TokenResponse{}, err
	}
	return s.issueTokens(ctx, client, user.ID, scope, audience, "", false, "", "", "", time.Time{}, true)
}

func (s *Service) resolveAssertionSubject(ctx context.Context, issuer *oauth.TrustedIssuer, claims map[string]any) (oauth.User, error) {
	sub, _ := jwtassert.StringClaim(claims, "sub")
	if sub == "" {
		return oauth.User{}, oauth.InvalidGrant("assertion subject is invalid")
	}
	switch issuer.SubjectMapping {
	case "email":
		email, _ := jwtassert.StringClaim(claims, "email")
		if email == "" {
			return oauth.User{}, oauth.InvalidGrant("trusted issuer maps subjects by email but the assertion has no email claim")
		}
		u, err := s.store.Users().GetByEmail(ctx, email)
		if errors.Is(err, oauth.ErrNotFound) {
			// Email-mapped subjects are never provisioned: provisioning keys
			// on `sub`, which says nothing about who owns the address.
			return oauth.User{}, oauth.InvalidGrant("unknown subject")
		}
		if err != nil {
			return oauth.User{}, oauth.ServerError(err)
		}
		return u, nil
	case "", "sub":
		u, err := s.store.Users().GetByID(ctx, sub)
		if errors.Is(err, oauth.ErrNotFound) {
			// JIT provisioning is deferred: oauth.User has no enabled flag
			// yet, so provisioning an auto-created account would silently
			// bypass the reference's disabled-user check.
			return oauth.User{}, oauth.InvalidGrant("assertion subject has no local user and the issuer does not allow provisioning")
		}
		if err != nil {
			return oauth.User{}, oauth.ServerError(err)
		}
		return u, nil
	default:
		return oauth.User{}, oauth.ServerError(fmt.Errorf("unsupported subject mapping %q", issuer.SubjectMapping))
	}
}

// JWKSCache returns the cache backing trusted-issuer key resolution. It lets
// an operator preload keys for issuers whose JWKS endpoint is reachable only
// through a private network (still subject to the same validation).
func (s *Service) JWKSCache() *jwtassert.Cache { return s.jwksCache }

// PutTrustedIssuer, ListTrustedIssuers and DeleteTrustedIssuer expose the
// repository to the administrative layer. Subject mapping is validated here
// so callers cannot persist an unusable configuration.
func (s *Service) PutTrustedIssuer(ctx context.Context, ti oauth.TrustedIssuer) error {
	switch ti.SubjectMapping {
	case "", "sub", "email":
	default:
		return oauth.InvalidRequest("unsupported subject mapping")
	}
	if ti.JWKSURI == "" {
		return oauth.InvalidRequest("jwks_uri is required")
	}
	return s.store.TrustedIssuers().Put(ctx, ti)
}

func (s *Service) ListTrustedIssuers(ctx context.Context) ([]oauth.TrustedIssuer, error) {
	return s.store.TrustedIssuers().List(ctx)
}

func (s *Service) DeleteTrustedIssuer(ctx context.Context, id string) error {
	return s.store.TrustedIssuers().Delete(ctx, id)
}
