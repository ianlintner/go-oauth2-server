package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/server"
)

// RFC 9728 §3 metadata: every field is asserted explicitly because the pinned
// conformance runner does not execute expect.jsonSchema (B1). No secret member
// may appear in either document.

const prResource1 = "https://resource.example.com/resource1"
const prAPIv2 = "https://resource.example.com/api/v2"

func prDeps() server.Deps {
	return server.Deps{
		Issuer: issuer,
		ProtectedResources: []conformance.ProtectedResource{
			{Resource: prResource1, Scopes: []string{"read"}, AllowedClients: []string{"client-a"}},
			{Resource: prAPIv2, Scopes: []string{"read", "write"}, AllowedClients: []string{"client-a"}},
		},
	}
}

func prGet(t *testing.T, h http.Handler, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func assertPRFields(t *testing.T, rec *httptest.ResponseRecorder, wantResource string, wantScopes []string) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body map[string]json.RawMessage
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	base := strings.TrimRight(issuer, "/")
	want := map[string]any{
		"resource":                 wantResource,
		"authorization_servers":    []any{issuer},
		"jwks_uri":                 base + "/.well-known/jwks.json",
		"bearer_methods_supported": []any{"header"},
		"scopes_supported":         toAnySlice(wantScopes),
	}
	for field, expected := range want {
		raw, ok := body[field]
		if !ok {
			t.Fatalf("missing RFC 9728 field %q in %v", field, body)
		}
		var got any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		assertJSONEqual(t, field, got, expected)
	}
	for _, secret := range []string{"client_secret", "jwks_private", "private_key", "client_secret_jwt", "secret"} {
		if _, ok := body[secret]; ok {
			t.Fatalf("secret member %q leaked into metadata", secret)
		}
	}
	for field := range body {
		if _, ok := want[field]; !ok {
			t.Fatalf("unexpected member %q in metadata", field)
		}
	}
}

func toAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func assertJSONEqual(t *testing.T, field string, got, want any) {
	t.Helper()
	g, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	w, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if string(g) != string(w) {
		t.Fatalf("%s = %s, want %s", field, g, w)
	}
}

func TestProtectedResourceMetadataRoot(t *testing.T) {
	assertPRFields(t, prGet(t, server.New(prDeps()), "/.well-known/oauth-protected-resource"), issuer, []string{"openid", "read"})
}

func TestProtectedResourceMetadataPathInsertion(t *testing.T) {
	h := server.New(prDeps())
	for path, tc := range map[string]struct {
		resource string
		scopes   []string
	}{
		"/.well-known/oauth-protected-resource/resource1": {prResource1, []string{"read"}},
		"/.well-known/oauth-protected-resource/api/v2":    {prAPIv2, []string{"read", "write"}},
	} {
		t.Run(path, func(t *testing.T) {
			assertPRFields(t, prGet(t, h, path), tc.resource, tc.scopes)
		})
	}
}

func TestProtectedResourceMetadataUnknownPathNeverFallsBackToRoot(t *testing.T) {
	h := server.New(prDeps())
	for _, path := range []string{
		"/.well-known/oauth-protected-resource/unknown",
		"/.well-known/oauth-protected-resource/resource1/",
		"/.well-known/oauth-protected-resource/",
		"/.well-known/oauth-protected-resource/resource1/extra",
	} {
		rec := prGet(t, h, path)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), `"resource"`) {
			t.Fatalf("%s: metadata leaked on unknown path", path)
		}
	}
}

func TestUserInfoBearerChallengesCarryResourceMetadata(t *testing.T) {
	e := newTokenEnv(t)
	want := `Bearer resource_metadata="` + strings.TrimRight(issuer, "/") + `/.well-known/oauth-protected-resource"`
	if got := e.get("/oauth/userinfo").Header().Get("WWW-Authenticate"); got != want {
		t.Fatalf("missing-token challenge = %q, want %q", got, want)
	}
	if rec := e.get("/oauth/userinfo", bearerAuth("not-a-valid-token")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid token status = %d", rec.Code)
	} else {
		invalidWant := `Bearer error="invalid_token", resource_metadata="` + strings.TrimRight(issuer, "/") + `/.well-known/oauth-protected-resource"`
		if got := rec.Header().Get("WWW-Authenticate"); got != invalidWant {
			t.Fatalf("invalid-token challenge = %q, want %q", got, invalidWant)
		}
	}
}

// Contract §2b permits empty scopes/allowed_clients arrays. A seeded entry
// with both empty must still publish valid path-insertion metadata.
func TestProtectedResourceMetadataWithEmptySeedArrays(t *testing.T) {
	d := prDeps()
	d.ProtectedResources = []conformance.ProtectedResource{{Resource: prResource1}}
	assertPRFields(t, prGet(t, server.New(d), "/.well-known/oauth-protected-resource/resource1"), prResource1, []string{})
}

// A router with no configured issuer has no absolute resource identifier to
// advertise: both documents must 404 rather than emit a malformed relative URL.
func TestProtectedResourceMetadataWithoutIssuerIsNotFound(t *testing.T) {
	h := server.NewRouter()
	for _, path := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/resource1",
	} {
		if rec := prGet(t, h, path); rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404", path, rec.Code)
		}
	}
}

// Duplicate path keys injected directly through Deps (bypassing seed
// validation) must fail closed deterministically, never pick one arbitrarily.
func TestProtectedResourceMetadataAmbiguousPathFailsClosed(t *testing.T) {
	d := prDeps()
	d.ProtectedResources = append(d.ProtectedResources,
		conformance.ProtectedResource{Resource: "https://other.example/resource1", Scopes: []string{"write"}})
	if rec := prGet(t, server.New(d), "/.well-known/oauth-protected-resource/resource1"); rec.Code != http.StatusNotFound {
		t.Fatalf("ambiguous path: status = %d, want 404", rec.Code)
	}
}
