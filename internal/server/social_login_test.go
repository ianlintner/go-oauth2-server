package server_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSocialLoginRoutes(t *testing.T) {
	f := newSocialFixture(t, true)

	// unknown provider on login -> clear 4xx (invalid_request)
	rec := f.get("/auth/login/conformance-unsupported-provider", "application/json", "")
	if rec.Code != http.StatusBadRequest || jsonError(rec) != "invalid_request" {
		t.Fatalf("unknown login = %d %s, want 400 invalid_request", rec.Code, rec.Body.String())
	}

	// known but unconfigured -> provider_not_configured (github)
	rec = f.get("/auth/login/github", "application/json", "")
	if rec.Code != http.StatusBadRequest || jsonError(rec) != "provider_not_configured" {
		t.Fatalf("github login = %d %s, want 400 provider_not_configured", rec.Code, rec.Body.String())
	}

	// configured -> 302 with state, PKCE challenge and a session cookie.
	f.login(t)
	rec = f.get("/auth/login/google", "", "")
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Query().Get("state") == "" || loc.Query().Get("client_id") == "" ||
		loc.Query().Get("redirect_uri") == "" || loc.Query().Get("response_type") != "code" ||
		loc.Query().Get("scope") == "" || loc.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("redirect lacks OAuth parameters: %s", loc)
	}
	if !strings.Contains(loc.Query().Get("redirect_uri"), "/auth/callback/google") {
		t.Fatalf("redirect_uri = %q", loc.Query().Get("redirect_uri"))
	}
	if strings.Contains(rec.Body.String(), "secret") {
		t.Fatal("provider secret leaked into response body")
	}

	// Every social cookie carries the safe attributes even in dev mode.
	for _, c := range rec.Result().Cookies() {
		if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
			t.Fatalf("social cookie lacks safe attributes: %+v", c)
		}
	}

	// Each guard gets its own login: state is single use, so a callback
	// consumed by one guard cannot be reused by the next scenario.
	_, cookie := f.login(t)
	rec = f.get("/auth/callback/google?code=dummy", "application/json", cookie)
	if rec.Code != http.StatusForbidden || jsonError(rec) != "access_denied" {
		t.Fatalf("missing state = %d %s, want 403 access_denied", rec.Code, rec.Body.String())
	}
	_, cookie = f.login(t)
	rec = f.get("/auth/callback/google?code=dummy&state=wrong", "application/json", cookie)
	if rec.Code != http.StatusForbidden || jsonError(rec) != "access_denied" {
		t.Fatalf("state mismatch = %d %s, want 403 access_denied", rec.Code, rec.Body.String())
	}
	state, cookie := f.login(t)
	rec = f.get("/auth/callback/github?code=dummy&state="+state, "application/json", cookie)
	if rec.Code != http.StatusBadRequest || jsonError(rec) != "invalid_request" {
		t.Fatalf("provider mismatch = %d %s, want 400 invalid_request", rec.Code, rec.Body.String())
	}
	state, cookie = f.login(t)
	rec = f.get("/auth/callback/conformance-unsupported-provider?code=dummy&state="+state, "application/json", cookie)
	if rec.Code != http.StatusBadRequest || jsonError(rec) != "invalid_request" {
		t.Fatalf("unsupported callback = %d %s, want 400 invalid_request", rec.Code, rec.Body.String())
	}
}

func TestSocialDefaultReturnToFromConfig(t *testing.T) {
	f := newSocialFixtureWithReturnTo(t, true, "/profile")
	state, cookie := f.login(t)
	rec := f.get("/auth/callback/google?code=valid-code&state="+url.QueryEscape(state), "", cookie)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/profile" {
		t.Fatalf("callback = %d %q, want 302 /profile", rec.Code, rec.Header().Get("Location"))
	}
}

func TestSocialCallbackSuccessAndStateReplay(t *testing.T) {
	f := newSocialFixture(t, true)
	state, cookie := f.login(t)

	rec := f.get("/auth/callback/google?code=valid-code&state="+url.QueryEscape(state), "", cookie)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("success callback = %d loc %q body %s, want 302 /", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	// The default destination must be a real route: a redirect to a
	// missing handler would strand the user on a 404.
	landing := f.get(rec.Header().Get("Location"), "application/json", "")
	if landing.Code != http.StatusOK {
		t.Fatalf("post-login landing %q = %d, want 200", rec.Header().Get("Location"), landing.Code)
	}
	var found bool
	for _, c := range rec.Result().Cookies() {
		if strings.Contains(c.Name, "oauth2_session") {
			found = true
		}
	}
	if !found {
		t.Fatal("successful callback did not establish a login session")
	}
	// state is single use: replay with the old cookie is rejected.
	rec = f.get("/auth/callback/google?code=valid-code&state="+url.QueryEscape(state), "application/json", cookie)
	if rec.Code != http.StatusForbidden || jsonError(rec) != "access_denied" {
		t.Fatalf("state replay = %d %s, want 403 access_denied", rec.Code, rec.Body.String())
	}
}

func TestSocialRoutesAvailableOutsideConformance(t *testing.T) {
	f := newSocialFixture(t, false)
	rec := f.get("/auth/login/google", "", "")
	if rec.Code != http.StatusFound {
		t.Fatalf("non-conformance login = %d, want 302", rec.Code)
	}
}

func TestSocialProviderNotConfiguredWithEmptyRegistry(t *testing.T) {
	f := newSocialFixture(t, false)
	f.reg.Clear()
	rec := f.get("/auth/login/google", "application/json", "")
	if rec.Code != http.StatusBadRequest || jsonError(rec) != "provider_not_configured" {
		t.Fatalf("no-provider login = %d %s, want 400 provider_not_configured", rec.Code, rec.Body.String())
	}
}
