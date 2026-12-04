package server_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
)

// OIDC Core §3.1.2.1 prompt handling at the authorization endpoint.

func TestAuthorizePromptNoneWithoutSessionRedirectsLoginRequired(t *testing.T) {
	e := newHandlerEnv(t)
	rec := e.get("/oauth/authorize?" + authQuery("client-a", callback, map[string]string{"prompt": "none", "state": "s-none"}))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") || loc.Query().Get("error") != "login_required" || loc.Query().Get("state") != "s-none" {
		t.Fatalf("Location = %q, want callback with error=login_required and state", loc)
	}
}

func TestAuthorizePromptLoginForcesReauthentication(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	approveClient(t, e.store, "user-1", "client-a")
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"prompt": "login"}), cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/login" || loc.Host != "" || strings.Contains(loc.String(), "code=") {
		t.Fatalf("Location = %q, want the login page and no code", loc)
	}
	rq := loc.Query().Get("return_query")
	if rq == "" || strings.Contains(rq, "prompt") {
		t.Fatalf("return_query = %q, want the request without the one-shot prompt=login", rq)
	}
	// After the re-login the carried request proceeds with a code.
	rec = e.get("/oauth/authorize?"+rq, cookie(c))
	if got := rec.Header().Get("Location"); !strings.Contains(got, "code=") {
		t.Fatalf("carried request Location = %q, want a code", got)
	}
}

func TestAuthorizePromptCarriedAcrossLogin(t *testing.T) {
	e := newHandlerEnv(t)
	rec := e.get("/oauth/authorize?" + authQuery("client-a", callback, map[string]string{"prompt": "consent"}))
	if rq := location(t, rec).Query().Get("return_query"); !strings.Contains(rq, "prompt=consent") {
		t.Fatalf("return_query = %q, want prompt carried", rq)
	}
}

// OIDC Core §5.4 scope-gated claims, from stored user data only.
func TestUserInfoReturnsScopeGatedClaims(t *testing.T) {
	e := newTokenEnv(t)
	h, err := secret.Hash(oauth.CryptoRandom{}, "test-only-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.Users().Create(context.Background(), oauth.User{ID: "user-9", Username: "carol", Email: "carol@example.invalid", PasswordHash: h}); err != nil {
		t.Fatal(err)
	}
	get := func(scope string) map[string]any {
		at := e.issueAccessTokenScope(t, "client-a", "user-9", scope)
		rec := e.get("/oauth/userinfo", bearerAuth(at.Value))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
		}
		return jsonBody(t, rec)
	}
	b := get("openid")
	if b["email"] != nil || b["preferred_username"] != nil {
		t.Fatalf("openid only leaked claims: %v", b)
	}
	b = get("openid email profile")
	if b["email"] != "carol@example.invalid" || b["preferred_username"] != "carol" || b["sub"] != "user-9" {
		t.Fatalf("claims = %v", b)
	}
	b = get("openid email")
	if b["email"] != "carol@example.invalid" || b["preferred_username"] != nil {
		t.Fatalf("claims = %v", b)
	}
}
