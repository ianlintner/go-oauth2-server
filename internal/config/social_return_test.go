package config_test

import (
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/config"
)

func TestSocialDefaultReturnToConformance(t *testing.T) {
	m := conformanceEnv(t)
	m["OAUTH2_SOCIAL_DEFAULT_RETURN_TO"] = "/profile"
	cfg, err := config.Load(env(m))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SocialDefaultReturnTo != "/profile" {
		t.Fatalf("SocialDefaultReturnTo = %q", cfg.SocialDefaultReturnTo)
	}
}

func TestSocialDefaultReturnToRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, value, want string
	}{
		{"external", "https://attacker.example/", "same-origin"},
		{"protocol relative", "//attacker.example/", "same-origin"},
		{"not a path", "profile", "absolute path"},
		{"query", "/profile?x=1", "query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := conformanceEnv(t)
			m["OAUTH2_SOCIAL_DEFAULT_RETURN_TO"] = tc.value
			if _, err := config.Load(env(m)); err == nil {
				t.Fatalf("accepted %q", tc.value)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestSocialDefaultReturnToOutsideConformance(t *testing.T) {
	m := baseEnv(t)
	m["OAUTH2_SOCIAL_DEFAULT_RETURN_TO"] = "/profile"
	if _, err := config.Load(env(m)); err == nil {
		t.Fatal("accepted default return-to outside conformance mode")
	}
}
