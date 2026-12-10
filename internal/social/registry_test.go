// Package social_test proves the provider registry and the login state
// binding used by the operations social-login scenarios.
package social_test

import (
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/social"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestRegistryKnownProvidersAndConfiguration(t *testing.T) {
	r := social.NewRegistry(env(map[string]string{
		"OAUTH2_GOOGLE_CLIENT_ID":     "conformance-dummy-client",
		"OAUTH2_GOOGLE_CLIENT_SECRET": "conformance-dummy-secret",
	}))
	if !r.Has("google") || !r.Has("github") {
		t.Fatal("google and github must be known providers")
	}
	if !r.Configured("google") {
		t.Fatal("google with both credentials must be configured")
	}
	if r.Configured("github") {
		t.Fatal("github without credentials must be unconfigured")
	}
	if r.Has("conformance-unsupported-provider") {
		t.Fatal("unknown provider must not be in the registry")
	}
	if !r.AnyConfigured() {
		t.Fatal("at least one configured provider expected")
	}
}

func TestRegistryRequiresBothCredentials(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"id only", map[string]string{"OAUTH2_GITHUB_CLIENT_ID": "id"}},
		{"secret only", map[string]string{"OAUTH2_GITHUB_CLIENT_SECRET": "secret"}},
		{"empty values", map[string]string{"OAUTH2_GITHUB_CLIENT_ID": " ", "OAUTH2_GITHUB_CLIENT_SECRET": " "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if social.NewRegistry(env(tc.env)).Configured("github") {
				t.Fatal("provider configured from incomplete credentials")
			}
		})
	}
}

func TestPlaceholderTenantProvidersStayUnconfigured(t *testing.T) {
	r := social.NewRegistry(env(map[string]string{
		"OAUTH2_OKTA_CLIENT_ID":      "id",
		"OAUTH2_OKTA_CLIENT_SECRET":  "secret",
		"OAUTH2_AUTH0_CLIENT_ID":     "id",
		"OAUTH2_AUTH0_CLIENT_SECRET": "secret",
	}))
	for _, name := range []string{"okta", "auth0"} {
		if r.Configured(name) {
			t.Errorf("%s must not be configured without a tenant domain", name)
		}
	}
	if r.AnyConfigured() {
		t.Fatal("placeholder credentials must not enable any provider")
	}
}

func TestRegistryEndpointsAreFixed(t *testing.T) {
	r := social.NewRegistry(env(map[string]string{
		"OAUTH2_GOOGLE_CLIENT_ID":     "id",
		"OAUTH2_GOOGLE_CLIENT_SECRET": "secret",
	}))
	p, ok := r.Provider("google")
	if !ok {
		t.Fatal("google missing")
	}
	if !strings.HasPrefix(p.Endpoints.Authorize, "https://accounts.google.com/") {
		t.Errorf("authorize URL = %q", p.Endpoints.Authorize)
	}
	if !p.PKCE {
		t.Error("google must use PKCE S256")
	}
	gh, ok := r.Provider("github")
	if !ok {
		t.Fatal("github missing")
	}
	if !strings.HasPrefix(gh.Endpoints.Authorize, "https://github.com/") {
		t.Errorf("github authorize URL = %q", gh.Endpoints.Authorize)
	}
}
