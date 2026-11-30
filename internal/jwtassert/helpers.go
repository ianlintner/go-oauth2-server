package jwtassert

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// StaticSourceFromJSON parses an inline public JWK set. Private members are
// rejected: registration must never place signing material in the store and
// a verifier must never trust a key it cannot prove is public.
func StaticSourceFromJSON(raw string) (Source, error) {
	if _, err := ValidateJWKS(raw); err != nil {
		return nil, oauth.InvalidClient("Client inline JWKS is not valid JSON", false)
	}
	// StaticSource carries the raw JSON; Keys re-validates it on each use so
	// an inline JWKS can never smuggle private key material into a verifier.
	return StaticSource(raw), nil
}

// CachedSource fetches a remote JWKS through the SSRF-guarded cache.
type CachedSource struct {
	Cache *Cache
	URI   string
}

func (s *CachedSource) Keys(ctx context.Context) (jose.JSONWebKeySet, error) {
	return s.Cache.Fetch(ctx, s.URI)
}

// NumberClaim returns an integer-valued numeric date claim.
func NumberClaim(claims map[string]any, name string) (int64, bool) {
	return number(claims[name])
}

// HasAudience reports whether the assertion targets the given audience.
func HasAudience(claims map[string]any, audience string) bool {
	for _, a := range AudienceClaim(claims) {
		if a == audience {
			return true
		}
	}
	return false
}

// AcceptedAudience mirrors the reference: the AS's issuer identifier and
// token endpoint are always accepted, plus any audience the trusted-issuer
// registry explicitly allows. The allowlist extends that baseline; it does
// not replace it.
func AcceptedAudience(claims map[string]any, allowed []string, endpoint, issuer string) bool {
	for _, a := range AudienceClaim(claims) {
		if a == endpoint || a == issuer {
			return true
		}
		for _, want := range allowed {
			if a == want {
				return true
			}
		}
	}
	return false
}

// ValidateClientRegistration enforces registration-time key invariants for
// every client-creation path (admin, conformance seed and future dynamic
// registration). Verification-time checks still apply: this is defence in
// depth, not a replacement for ValidateJWKS.
func ValidateClientRegistration(c oauth.Client) error {
	if err := validateMTLSRegistration(c); err != nil {
		return err
	}
	if c.JWKS == "" && c.JWKSURI == "" {
		if c.AuthMethod == oauth.MethodPrivateKeyJWT {
			return oauth.InvalidClientMetadata("private_key_jwt requires jwks or jwks_uri")
		}
		return nil
	}
	if c.JWKS != "" && c.JWKSURI != "" {
		return oauth.InvalidClientMetadata("jwks and jwks_uri are mutually exclusive")
	}
	if c.AuthMethod != oauth.MethodPrivateKeyJWT && c.AuthMethod != "" {
		return oauth.InvalidClientMetadata("jwks/jwks_uri require private_key_jwt")
	}
	if c.JWKS == "" {
		return nil
	}
	set, err := ValidateJWKS(c.JWKS)
	if err != nil {
		return oauth.InvalidClientMetadata("jwks is invalid or contains private key material")
	}
	for _, key := range set.Keys {
		if key.Valid() && key.IsPublic() && (key.Use == "" || key.Use == "sig") {
			return nil
		}
	}
	return oauth.InvalidClientMetadata("jwks has no usable verification key")
}

// validateMTLSRegistration enforces the RFC 8705 registration invariants: a
// tls_client_auth client has a parseable subject DN, a confidential client
// with no secret or keys; the DN and certificate-bound-token flag exist only on
// such a client.
func validateMTLSRegistration(c oauth.Client) error {
	if c.AuthMethod != oauth.MethodTLSClientAuth {
		if c.TLSClientAuthSubjectDN != "" {
			return oauth.InvalidClientMetadata("tls_client_auth_subject_dn requires tls_client_auth")
		}
		if c.TLSClientCertificateBoundAccessTokens {
			return oauth.InvalidClientMetadata("tls_client_certificate_bound_access_tokens requires tls_client_auth")
		}
		return nil
	}
	if c.Public || c.SecretHash != "" || c.JWKS != "" || c.JWKSURI != "" {
		return oauth.InvalidClientMetadata("tls_client_auth is a confidential method without a secret or keys")
	}
	if _, err := mtls.ParseDN(c.TLSClientAuthSubjectDN); err != nil {
		return oauth.InvalidClientMetadata("tls_client_auth requires a valid RFC 4514 tls_client_auth_subject_dn")
	}
	return nil
}

// AssertionIssuer reads the UNVERIFIED `iss` claim to select the trusted
// issuer row before the JWKS fetch. No trust decision rests on this value:
// Verify still proves the signature with that row's keys and the caller
// re-checks the verified `iss` equals the row's issuer.
func AssertionIssuer(token, issuer string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var claims struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return false
	}
	return claims.Iss == issuer
}
