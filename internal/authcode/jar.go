package authcode

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// RFC 9101 JWT-secured authorization requests (JAR).
//
// Mirrors rust-oauth2-server@2482758d handlers/oauth.rs process_jar, with the
// RFC winning where the reference deviates:
//
//   - A signed request object is verified against the client's registered
//     JWKS (jwks or jwks_uri), with the same algorithms as private_key_jwt.
//     The reference's HS256-with-client-secret path is not mirrored: this
//     port stores only secret hashes, so there is no key to verify with.
//   - alg=none is accepted, as in the reference, only from a public client
//     and only when neither the client nor the server requires signed request
//     objects (RFC 9101 §10.5); otherwise it is invalid_request_object.
//   - Only the request object's parameters are used (RFC 9101 §6.3); the
//     reference merges in query parameters as fallbacks.
//   - Verification failures are invalid_request_object (RFC 9101 §6.2), not
//     the reference's invalid_request, and are never redirected: the redirect
//     URI is itself inside the untrusted object.

// RequestObjectTypes are the accepted typ header values (RFC 9101 §10.8).
var requestObjectTypes = []string{"oauth-authz-req+jwt", "JWT"}

// requestObjectSkew is the tolerance for iat/nbf in the future.
const requestObjectSkew = time.Minute

// RequestObjectSigningAlgs is the request_object_signing_alg_values_supported
// metadata value.
func RequestObjectSigningAlgs() []string {
	out := make([]string, 0, len(assertionAlgorithms))
	for _, a := range assertionAlgorithms {
		out = append(out, string(a))
	}
	return out
}

// RequireSignedRequestObject reports the server-wide RFC 9101 §10.5 policy.
func (s *Service) RequireSignedRequestObject() bool { return s.requireSigned }

func (s *Service) signedObjectRequired(c oauth.Client) bool {
	return s.requireSigned || c.RequireSignedRequestObject
}

// RequestObjectParams resolves an authorization request carrying a request
// object by value (?client_id=..&request=..). It returns the parameters the
// request must be processed with: exactly the object's claims, plus the
// outer client_id. Every failure is non-redirectable.
func (s *Service) RequestObjectParams(ctx context.Context, p oauth.Params) (oauth.Params, error) {
	id := p.Get("client_id")
	if id == "" {
		return oauth.Params{}, oauth.InvalidRequest("client_id is required")
	}
	c, err := s.store.Clients().Get(ctx, id)
	switch {
	case errors.Is(err, oauth.ErrNotFound):
		return oauth.Params{}, oauth.InvalidClient("unknown client", false).WithStatus(401)
	case err != nil:
		return oauth.Params{}, oauth.ServerError(err)
	}
	return s.verifyRequestObject(ctx, c, p.Get("request"))
}

// verifyRequestObject verifies a request object issued by client c and
// converts its claims to authorization request parameters.
func (s *Service) verifyRequestObject(ctx context.Context, c oauth.Client, object string) (oauth.Params, error) {
	bad := oauth.InvalidRequestObject
	parts := strings.Split(object, ".")
	if len(parts) != 3 {
		return oauth.Params{}, bad("request object is not a compact JWS")
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil || json.Unmarshal(raw, &header) != nil {
		return oauth.Params{}, bad("request object header is malformed")
	}

	now := s.clock.Now()
	var claims map[string]any
	if strings.EqualFold(header.Alg, "none") {
		if s.signedObjectRequired(c) {
			return oauth.Params{}, bad("request object must be signed")
		}
		if !c.Public {
			return oauth.Params{}, bad("a confidential client must sign its request object")
		}
		// RFC 7515 §6 / RFC 7518 §3.6: an unsecured JWS has an empty signature.
		if header.Alg != "none" || parts[2] != "" {
			return oauth.Params{}, bad("unsigned request object is malformed")
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil || json.Unmarshal(raw, &claims) != nil || claims == nil {
			return oauth.Params{}, bad("request object payload is malformed")
		}
	} else {
		source, err := s.clientSource(ctx, c)
		if err != nil {
			return oauth.Params{}, bad("client has no registered keys for request object verification")
		}
		res, err := jwtassert.VerifySignature(ctx, object, source, assertionAlgorithms, requestObjectTypes...)
		if err != nil {
			if oe := oauth.AsError(err); oe.Code == oauth.CodeServerError {
				return oauth.Params{}, oe
			}
			return oauth.Params{}, bad("request object signature verification failed")
		}
		claims = res.Claims
		// RFC 9101 §4: a signed object names its issuer (the client) and its
		// audience (this server); exp bounds its use.
		if iss, _ := jwtassert.StringClaim(claims, "iss"); iss != c.ID {
			return oauth.Params{}, bad("request object iss must be the client_id")
		}
		if s.issuer == "" || !jwtassert.HasAudience(claims, s.issuer) && !jwtassert.HasAudience(claims, s.authorizationEndpoint()) {
			return oauth.Params{}, bad("request object audience is not this server")
		}
		if _, ok := jwtassert.NumberClaim(claims, "exp"); !ok {
			return oauth.Params{}, bad("request object exp is required")
		}
	}
	if err := checkObjectTimes(claims, now); err != nil {
		return oauth.Params{}, err
	}
	if iss, present := claims["iss"]; present && iss != c.ID {
		return oauth.Params{}, bad("request object iss must be the client_id")
	}
	// RFC 9101 §6.3: the client_id claim, when present, must equal the
	// client_id request parameter.
	if cid, present := claims["client_id"]; present && cid != c.ID {
		return oauth.Params{}, oauth.InvalidRequest("request object client_id does not match the client_id parameter")
	}
	// RFC 9101 §4: request and request_uri must not appear inside.
	if _, ok := claims["request"]; ok {
		return oauth.Params{}, bad("request object must not contain request")
	}
	if _, ok := claims["request_uri"]; ok {
		return oauth.Params{}, bad("request object must not contain request_uri")
	}

	vals := url.Values{}
	for name, v := range claims {
		if name == "resource" {
			switch r := v.(type) {
			case string:
				vals.Add("resource", r)
			case []any:
				for _, item := range r {
					s, ok := item.(string)
					if !ok {
						return oauth.Params{}, bad("request object claim resource must contain only strings")
					}
					vals.Add("resource", s)
				}
			default:
				return oauth.Params{}, bad("request object claim resource must be a string or array of strings")
			}
			continue
		}
		// response_mode is a closed-set string (RFC 9207): a non-string claim
		// (number, bool, null, array or object) is refused before any
		// stringification branch below could silently coerce it. This must
		// happen before ParseResponseMode is ever reached.
		if name == "response_mode" {
			if _, ok := v.(string); !ok {
				return oauth.Params{}, bad("request object claim response_mode must be a string")
			}
		}
		switch val := v.(type) {
		case string:
			vals.Set(name, val)
		case float64:
			// A JSON number whose integer value is a whole second (e.g.
			// max_age) is formatted without a fractional part; a fractional
			// number keeps its digits and is rejected downstream.
			vals.Set(name, strconv.FormatFloat(val, 'f', -1, 64))
		case []any, map[string]any:
			// authorization_details (RFC 9396 §3) and claims are JSON
			// structures inside a request object.
			raw, err := json.Marshal(val)
			if err != nil {
				return oauth.Params{}, oauth.ServerError(err)
			}
			vals.Set(name, string(raw))
		default:
			// A boolean or null is not a valid string encoding of any
			// authorization request parameter. max_age and prompt are parsed
			// strictly, so a non-string assertion for a recognized parameter is
			// refused outright rather than silently discarded (a null/bool
			// prompt would otherwise vanish and be treated as absent); any
			// other unrecognized parameter is ignored (RFC 6749 §3.1: unknown
			// parameters MUST be ignored), not treated as an error.
			if name == "max_age" || name == "prompt" || name == "response_mode" {
				return oauth.Params{}, bad("request object claim " + name + " is not a string")
			}
		}
	}
	vals.Set("client_id", c.ID)
	return oauth.ParamsFromValues(vals, "resource")
}

func checkObjectTimes(claims map[string]any, now time.Time) error {
	bad := oauth.InvalidRequestObject
	if v, present := claims["exp"]; present {
		exp, ok := jwtassert.NumberClaim(claims, "exp")
		if !ok || v == nil || !now.Before(time.Unix(exp, 0)) {
			return bad("request object has expired")
		}
	}
	if _, present := claims["nbf"]; present {
		nbf, ok := jwtassert.NumberClaim(claims, "nbf")
		if !ok || time.Unix(nbf, 0).After(now.Add(requestObjectSkew)) {
			return bad("request object is not yet valid")
		}
	}
	if _, present := claims["iat"]; present {
		iat, ok := jwtassert.NumberClaim(claims, "iat")
		if !ok || time.Unix(iat, 0).After(now.Add(requestObjectSkew)) {
			return bad("request object iat is in the future")
		}
	}
	return nil
}

func (s *Service) authorizationEndpoint() string {
	return strings.TrimRight(s.issuer, "/") + "/oauth/authorize"
}
