package authcode

import (
	"context"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// clientSecretJWAlgorithms is deliberately only HMAC: an assertion signed
// with an asymmetric algorithm cannot be verified with a shared secret, so
// accepting one would let a caller select a different trust path.
var clientSecretJWTAlgorithms = []jose.SignatureAlgorithm{jose.HS256, jose.HS384, jose.HS512}

// verifyClientSecretJWT implements RFC 7523 §2.2 client authentication: the
// client signs an assertion with its registered secret as the HMAC key.
// Signature and required-claim validation are shared with private_key_jwt;
// only the key material and allowed algorithms differ.
func (s *Service) verifyClientSecretJWT(ctx context.Context, c oauth.Client, p oauth.Params) error {
	typ := p.Get("client_assertion_type")
	if typ == "" {
		return invalidClientBody("Missing client_assertion_type")
	}
	if typ != clientAssertionTypeJWT {
		return invalidClientBody("Unsupported client_assertion_type")
	}
	assertion := p.Get("client_assertion")
	if assertion == "" {
		return invalidClientBody("Missing client_assertion")
	}
	if c.ClientSecretJWT == "" {
		return invalidClientBody("Client is not configured for client_secret_jwt authentication")
	}
	res, err := jwtassert.VerifyHMAC(assertion, []byte(c.ClientSecretJWT), clientSecretJWTAlgorithms, s.clock.Now())
	if err != nil {
		return invalidClientBody("client_secret_jwt validation failed")
	}
	iss, _ := jwtassert.StringClaim(res.Claims, "iss")
	sub, _ := jwtassert.StringClaim(res.Claims, "sub")
	if iss != c.ID || sub != c.ID {
		return invalidClientBody("JWT iss/sub must equal client_id")
	}
	if !jwtassert.HasAudience(res.Claims, s.tokenEndpoint) && !jwtassert.HasAudience(res.Claims, s.issuer) {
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
