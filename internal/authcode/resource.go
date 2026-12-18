package authcode

import (
	"net/url"
	"slices"
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// MaxResources bounds the number of distinct RFC 8707 resource indicators one
// request may carry. Sixteen is ample for realistic multi-API grants and keeps
// the resulting aud arrays bounded.
const MaxResources = 16

// validateResources resolves the RFC 8707 §2 resource indicators of a request
// to the audience of its access token. An omitted resource defaults to the
// issuer (the server's own resource endpoints), so a token never leaves
// without an audience. Every resource must be an absolute URI without a
// fragment, deduplicated in request order and capped at MaxResources.
//
// Access policy (settled B4/B2): the issuer is allowed by default; a resource
// with a matching protected_resources entry requires the client in that
// entry's allowed_clients; a non-empty client Resources allow-list is always
// enforced; an empty list fails closed in production and permits valid URIs
// in conformance mode only, never bypassing a matching registry ACL.
func (s *Service) validateResources(c oauth.Client, requested []string) ([]string, error) {
	if len(requested) == 0 {
		defaultAud := s.defaultAudience()
		if defaultAud == "" {
			return nil, nil // legacy services without a configured issuer
		}
		requested = []string{defaultAud}
	}
	out := make([]string, 0, len(requested))
	for _, resource := range requested {
		if !validResourceURI(resource) {
			return nil, oauth.InvalidTarget("resource must be an absolute URI without a fragment")
		}
		if !slices.Contains(out, resource) {
			out = append(out, resource)
		}
	}
	if len(out) > MaxResources {
		return nil, oauth.InvalidTarget("too many resources")
	}
	for _, resource := range out {
		if err := s.resourceAllowed(c, resource); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func validResourceURI(resource string) bool {
	if resource == "" || strings.Contains(resource, "#") {
		return false
	}
	u, err := url.Parse(resource)
	return err == nil && u.IsAbs() && (u.Host != "" || u.Opaque != "") && u.Fragment == ""
}

// resourceAllowed applies the settled B4 + B2 access rules to one validated
// URI. It deliberately does not reject unregistered resources in production
// when the client has an explicit allow-list: c.Resources is authoritative
// for that client; only an empty list fails closed.
func (s *Service) resourceAllowed(c oauth.Client, resource string) error {
	for _, entry := range s.protectedResources {
		if entry.Resource != resource {
			continue
		}
		if !slices.Contains([]string(entry.AllowedClients), c.ID) {
			return oauth.InvalidTarget("resource is not permitted for this client")
		}
	}
	if resource == s.defaultAudience() && resource != "" {
		return nil
	}
	if len(c.Resources) > 0 {
		if !slices.Contains(c.Resources, resource) {
			return oauth.InvalidTarget("resource is not permitted for this client")
		}
		return nil
	}
	if !s.conformanceMode {
		return oauth.InvalidTarget("resource is not permitted for this client")
	}
	return nil
}

// boundAudience returns the audiences an artifact that outlives its request
// (an authorization code, a refresh family or a device authorization) was
// bound to. A legacy record carries none and is resolved from the current
// request. An omitted requested resource inherits the bound set. A non-empty
// request must be a subset of the bound set (RFC 8707 §2.2): any URI outside
// it is invalid_target, never merged. Permissions are re-checked on every
// use so a revoked client registration stops working at once.
func (s *Service) boundAudience(c oauth.Client, bound, requested []string) ([]string, error) {
	if len(bound) == 0 {
		return s.validateResources(c, requested)
	}
	if len(requested) == 0 {
		requested = bound
	}
	validated, err := s.validateResources(c, requested)
	if err != nil {
		return nil, err
	}
	for _, resource := range validated {
		if !slices.Contains(bound, resource) {
			return nil, oauth.InvalidTarget("resource differs from the ones originally granted")
		}
	}
	return validated, nil
}

// keep the conformance type referenced in one place so the compiler catches
// a seed-schema drift at the boundary where ACLs are consumed.
var _ conformance.ProtectedResource
