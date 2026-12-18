package server

import (
	"net/http"
	"path"
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/conformance"
)

// RFC 9728 Protected Resource Metadata (§3, §3.1). The root document
// describes the issuer as a resource; path-insertion documents describe only
// seeded protected_resources entries, matched by exact URL path.

const protectedResourcePath = "/.well-known/oauth-protected-resource"

// protectedResourceHandlers holds the immutable inputs to the two metadata
// documents. ProtectedResources is indexed by the normalized URL path of each
// entry; a nil map means no seeded entries (root metadata only).
type protectedResourceHandlers struct {
	issuer        string
	byPath        map[string]conformance.ProtectedResource
	ambiguousPath bool
}

func newProtectedResourceHandlers(d Deps) *protectedResourceHandlers {
	h := &protectedResourceHandlers{issuer: d.Issuer}
	if len(d.ProtectedResources) == 0 {
		return h
	}
	h.byPath = make(map[string]conformance.ProtectedResource, len(d.ProtectedResources))
	for _, pr := range d.ProtectedResources {
		// Use the exact same canonicalization as seed validation: the mux
		// decodes/cleans request paths, so a non-canonical resource could
		// otherwise answer for another resource's identifier.
		path, canonical := conformance.ProtectedResourcePathKey(pr.Resource)
		if !canonical {
			h.ambiguousPath = true
			continue
		}
		if _, exists := h.byPath[path]; exists {
			// Duplicate keys must never resolve to an arbitrary entry.
			h.ambiguousPath = true
			continue
		}
		h.byPath[path] = pr
	}
	return h
}

func (h *protectedResourceHandlers) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	// Without a configured issuer there is no absolute resource identifier
	// to publish (RFC 9728 §2); never serve a malformed relative document.
	if h.issuer == "" {
		http.NotFound(w, r)
		return
	}
	h.write(w, h.issuer, []string{"openid", "read"})
}

func (h *protectedResourceHandlers) pathMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	key := strings.TrimPrefix(r.PathValue("path"), "/")
	// The mux already cleans and decodes URLs, but fail closed on any key
	// that is not a canonical relative path: no escapes, no dot segments.
	if key == "" || strings.Contains(key, "%") || key != path.Clean(key) ||
		key == "." || key == ".." || strings.HasPrefix(key, "../") ||
		h.ambiguousPath || h.issuer == "" {
		http.NotFound(w, r)
		return
	}
	pr, ok := h.byPath[key]
	if !ok {
		// Never fall back to the root document for an unknown path.
		http.NotFound(w, r)
		return
	}
	scopes := make([]string, len(pr.Scopes))
	copy(scopes, pr.Scopes)
	h.write(w, pr.Resource, scopes)
}

// write emits an RFC 9728 §3 document. Every URL is absolute and derived from
// the configured issuer, never from request headers; no secret is included.
func (h *protectedResourceHandlers) write(w http.ResponseWriter, resource string, scopes []string) {
	base := strings.TrimRight(h.issuer, "/")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 resource,
		"authorization_servers":    []string{h.issuer},
		"jwks_uri":                 base + "/.well-known/jwks.json",
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         scopes,
	})
}

// issuerMetadataURL is the RFC 9728 §5.1 resource_metadata challenge value
// for this server's own protected resource (/oauth/userinfo).
func issuerMetadataURL(issuer string) string {
	return strings.TrimRight(issuer, "/") + protectedResourcePath
}
