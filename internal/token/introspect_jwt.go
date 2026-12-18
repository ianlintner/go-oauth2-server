package token

import (
	"context"
	"errors"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// errIntrospectionJWTSignerMissing reports the server is asked to sign a
// JWT-secured introspection response without the RFC 9701 signer wired; a bug
// in assembly, never something a client causes.
var errIntrospectionJWTSignerMissing = errors.New("token: introspection JWT signer not configured")

// errIntrospectionAudienceMissing reports a sign request without a caller id;
// the aud claim is mandatory (RFC 9701 §5) and must be the calling client.
var errIntrospectionAudienceMissing = errors.New("token: introspection JWT requires an audience")

// IntrospectJWT signs an RFC 9701 JWT-secured token introspection response.
// The JOSE typ is "token-introspection+jwt"; the top-level claims are exactly
// iss, aud (the authenticated caller's client_id), iat and token_introspection
// (the RFC 7662 body). No sub, exp, active, client_id, scope, username, jti
// or kid claim ever appears at the top level, so the response leaks nothing
// that the plain RFC 7662 body does not already carry.
func (s *Service) IntrospectJWT(ctx context.Context, audience string, body map[string]any) (string, error) {
	if s.introSigner == nil {
		return "", oauth.ServerError(errIntrospectionJWTSignerMissing)
	}
	if audience == "" {
		return "", oauth.ServerError(errIntrospectionAudienceMissing)
	}
	if body == nil {
		body = map[string]any{"active": false}
	}
	claims := map[string]any{
		"iss":                 s.issuer,
		"aud":                 audience,
		"iat":                 s.clock.Now().Unix(),
		"token_introspection": body,
	}
	raw, err := s.introSigner.Sign(ctx, claims)
	if err != nil {
		return "", oauth.ServerError(err)
	}
	return raw, nil
}
