package config_test

import (
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/config"
)

// conformanceEnv is a valid conformance-mode environment.
func conformanceEnv(t *testing.T) map[string]string {
	t.Helper()
	m := baseEnv(t)
	m["OAUTH2_CONFORMANCE_MODE"] = "1"
	m["OAUTH2_CONFORMANCE_SEED"] = "seed.yaml"
	return m
}

const mockOrigin = "http://127.0.0.1:8098"

func withGoogleEndpoints(m map[string]string, auth, token, userinfo string) map[string]string {
	m["OAUTH2_GOOGLE_AUTH_URL"] = auth
	m["OAUTH2_GOOGLE_TOKEN_URL"] = token
	m["OAUTH2_GOOGLE_USERINFO_URL"] = userinfo
	return m
}

func TestProviderEndpointOverridesConformanceLoopback(t *testing.T) {
	m := withGoogleEndpoints(conformanceEnv(t),
		mockOrigin+"/authorize", mockOrigin+"/token", mockOrigin+"/userinfo")
	cfg, err := config.Load(env(m))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	ep, ok := cfg.ProviderEndpoints["google"]
	if !ok || ep.Authorize != mockOrigin+"/authorize" || ep.Token != mockOrigin+"/token" || ep.Userinfo != mockOrigin+"/userinfo" {
		t.Fatalf("ProviderEndpoints = %v", cfg.ProviderEndpoints)
	}
	if !cfg.ProviderBaseURLConfigurable() {
		t.Fatal("capability must be active when overrides are set")
	}
}

func TestProviderEndpointOverrideRefusals(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(map[string]string)
		wantErr string
	}{
		{"outside conformance", func(m map[string]string) {
			delete(m, "OAUTH2_CONFORMANCE_MODE")
			delete(m, "OAUTH2_CONFORMANCE_SEED")
			withGoogleEndpoints(m, mockOrigin+"/authorize", mockOrigin+"/token", mockOrigin+"/userinfo")
		}, "OAUTH2_CONFORMANCE_MODE"},
		{"non-loopback", func(m map[string]string) {
			withGoogleEndpoints(m, "https://accounts.google.com/authorize", mockOrigin+"/token", mockOrigin+"/userinfo")
		}, "loopback"},
		{"https loopback", func(m map[string]string) {
			withGoogleEndpoints(m, "https://127.0.0.1/authorize", mockOrigin+"/token", mockOrigin+"/userinfo")
		}, "http"},
		{"partial", func(m map[string]string) {
			m["OAUTH2_GOOGLE_AUTH_URL"] = mockOrigin + "/authorize"
		}, "all three"},
		{"userinfo in url", func(m map[string]string) {
			withGoogleEndpoints(m, "http://user@127.0.0.1:8098/authorize", mockOrigin+"/token", mockOrigin+"/userinfo")
		}, "userinfo"},
		{"query in url", func(m map[string]string) {
			withGoogleEndpoints(m, mockOrigin+"/authorize?x=1", mockOrigin+"/token", mockOrigin+"/userinfo")
		}, "query"},
		{"production", func(m map[string]string) {
			m["OAUTH2_ENVIRONMENT"] = "production"
			m["OAUTH2_ISSUER"] = "https://auth.example.com"
			m["OAUTH2_STORAGE_DSN"] = t.TempDir() + "/store.db"
			withGoogleEndpoints(m, mockOrigin+"/authorize", mockOrigin+"/token", mockOrigin+"/userinfo")
		}, "OAUTH2_CONFORMANCE_MODE"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := conformanceEnv(t)
			tc.mutate(m)
			cfg, err := config.Load(env(m))
			if err == nil {
				t.Fatalf("Load succeeded with %v: %+v", tc.name, cfg)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestNoOverridesMeansNoCapability(t *testing.T) {
	cfg, err := config.Load(env(conformanceEnv(t)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.ProviderEndpoints) != 0 || cfg.ProviderBaseURLConfigurable() {
		t.Fatalf("unexpected overrides: %v", cfg.ProviderEndpoints)
	}
}
