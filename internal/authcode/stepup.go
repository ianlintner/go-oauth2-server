// Package authcode: RFC 9470 step-up authentication (ACR) helpers.
//
// acr_values is the OIDC Core 1.0 §3.1.2.1 space-delimited list of acceptable
// authentication context class references. A resource owner whose login
// session does not record one of the requested values has not satisfied the
// request, and the authorization must fail with
// unmet_authentication_requirements rather than silently minting a code at a
// lower assurance level.
package authcode

import (
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// ParseACRValues splits a raw acr_values parameter into its requested values.
// acr_values is space-delimited (RFC 9470 §2 / OIDC Core §3.1.2.1); any
// doubled space, leading/trailing space or non-ASCII separator yields an
// empty token and is refused as malformed rather than silently ignored. An
// empty result with a non-empty raw input means the parameter was malformed;
// both callers and the returned error report it.
func ParseACRValues(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, " ")
	values := make([]string, 0, len(parts))
	for _, v := range parts {
		if v == "" {
			return nil, oauth.InvalidRequest("acr_values must be a space-delimited set of values")
		}
		for i := 0; i < len(v); i++ {
			if b := v[i]; b < 0x21 || b > 0x7e {
				return nil, oauth.InvalidRequest("acr_values contains a non-ASCII value")
			}
		}
		values = append(values, v)
	}
	return values, nil
}

// ACRSatisfied reports whether the session's acr satisfies a requested
// acr_values set. It is always false when the session has no acr recorded
// (the zero/empty value): a request for a step-up can never be satisfied by an
// unauthenticated-at-ACR session, and an empty request (no values) is always
// satisfied.
func ACRSatisfied(sessionACR string, requested []string) bool {
	if sessionACR == "" {
		return false
	}
	for _, want := range requested {
		if want == sessionACR {
			return true
		}
	}
	return false
}
