package social_test

import (
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/social"
)

func TestNewRegistryWithEndpointOverrides(t *testing.T) {
	ep := social.Endpoints{
		Authorize: "http://127.0.0.1:8098/authorize",
		Token:     "http://127.0.0.1:8098/token",
		Userinfo:  "http://127.0.0.1:8098/userinfo",
	}
	getenv := func(k string) string {
		if k == "OAUTH2_GOOGLE_CLIENT_ID" {
			return "synthetic"
		}
		if k == "OAUTH2_GOOGLE_CLIENT_SECRET" {
			return "synthetic-secret"
		}
		return ""
	}
	reg := social.NewRegistryWithEndpoints(getenv, map[string]social.Endpoints{"google": ep})
	p, ok := reg.Provider("google")
	if !ok || p.Endpoints != ep {
		t.Fatalf("google endpoints = %+v", p)
	}
	// A provider with no override keeps its fixed production endpoints.
	gh, ok := reg.Provider("github")
	if !ok || gh.Endpoints.Authorize != "https://github.com/login/oauth/authorize" {
		t.Fatalf("github endpoints = %+v", gh)
	}
	target, err := social.AuthorizeURL(p, "http://localhost:8080/auth/callback/google", "state", "verifier")
	if err != nil {
		t.Fatal(err)
	}
	if want := "http://127.0.0.1:8098/authorize?"; len(target) < len(want) || target[:len(want)] != want {
		t.Fatalf("authorize target = %q", target)
	}
}
