package server_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/session"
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
	if rq == "" || !strings.Contains(rq, "prompt=login") || !strings.Contains(rq, "_reauth=") {
		t.Fatalf("return_query = %q, want prompt=login preserved with signed _reauth demand", rq)
	}
	// Skipping the login POST and presenting the carried query with the old
	// session must NOT bypass prompt=login.
	bypass := e.get("/oauth/authorize?"+rq, cookie(c))
	if bLoc := location(t, bypass); bLoc.Path != "/auth/login" || bLoc.Query().Has("code") {
		t.Fatalf("skipped-login Location = %q, want /auth/login (no bypass)", bLoc)
	}
	// Completing the login POST mints a fresh session and single-use binding.
	e.clock.t = e.clock.t.Add(30 * time.Second)
	login := e.postForm("/auth/login", url.Values{
		"username": {"alice"}, "password": {"test-only-password"}, "return_query": {rq},
	}.Encode())
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %q", login.Code, login.Body.String())
	}
	freshCookie := cookieFromResponse(t, login)
	back := location(t, login)
	rec = e.get(back.String(), cookie(freshCookie))
	if got := rec.Header().Get("Location"); !strings.Contains(got, "code=") {
		t.Fatalf("post-login Location = %q, want a code", got)
	}
	// Replaying the completed continuation must NOT mint a second code.
	replay := e.get(back.String(), cookie(freshCookie))
	if rLoc := location(t, replay); rLoc.Path != "/auth/login" || rLoc.Query().Has("code") {
		t.Fatalf("replayed continuation Location = %q, want /auth/login (single-use)", rLoc)
	}
	// Replaying the login POST with the same _reauth demand must NOT mint a
	// second binding.
	e.clock.t = e.clock.t.Add(2 * time.Second)
	login2 := e.postForm("/auth/login", url.Values{
		"username": {"alice"}, "password": {"test-only-password"}, "return_query": {rq},
	}.Encode())
	if login2.Code != http.StatusFound {
		t.Fatalf("login2 = %d %q", login2.Code, login2.Body.String())
	}
	replay2 := e.get(location(t, login2).String(), cookie(cookieFromResponse(t, login2)))
	if rLoc := location(t, replay2); rLoc.Path != "/auth/login" || rLoc.Query().Has("code") {
		t.Fatalf("replayed login demand Location = %q, want /auth/login", rLoc)
	}
}

func TestAuthorizePromptConsentSurvivesLoginDetourForConsentHop(t *testing.T) {
	e := newHandlerEnv(t)
	// prompt=consent is one-shot but consumed by the *consent* page, not the
	// login detour: an anonymous prompt=consent request must carry the consent
	// prompt through login so the approval page is still shown afterwards.
	rec := e.get("/oauth/authorize?" + authQuery("client-a", callback, map[string]string{"prompt": "consent"}))
	loc := location(t, rec)
	if loc.Path != "/auth/login" {
		t.Fatalf("anonymous prompt=consent Location = %q, want the login page", loc)
	}
	if rq := loc.Query().Get("return_query"); !strings.Contains(rq, "prompt=consent") {
		t.Fatalf("return_query = %q, want prompt=consent preserved through login", rq)
	}
}

// prompt is validated as a space-delimited set over none/login/consent/
// select_account. An unknown value, or none combined with any other value, is
// invalid_request delivered to the validated redirect URI with state and iss.
func TestAuthorizePromptRejectsInvalidValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  string
	}{
		{"unknown", "bogus"},
		{"none with login", "none login"},
		{"none with consent", "consent none"},
		{"none with select_account", "none select_account"},
		{"unknown among valid", "login bogus"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHandlerEnv(t)
			c := e.login(t)
			rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{
				"prompt": tc.val, "state": "s-bad",
			}), cookie(c))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
			}
			loc := location(t, rec)
			if loc.Query().Get("error") != "invalid_request" ||
				loc.Query().Get("state") != "s-bad" ||
				loc.Query().Get("iss") == "" ||
				loc.Query().Has("code") {
				t.Fatalf("Location = %q, want invalid_request with state and iss", loc)
			}
		})
	}
}

// select_account is treated like login: a live session is forced to
// re-authenticate even when an approval is stored (single-account server).
// Skipping login must not bypass select_account, and the completed binding is
// single-use.
func TestAuthorizePromptSelectAccountForcesReauthentication(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	approveClient(t, e.store, "user-1", "client-a")
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"prompt": "select_account"}), cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/login" || loc.Host != "" || strings.Contains(loc.String(), "code=") {
		t.Fatalf("Location = %q, want the login page (select_account forces re-auth) and no code", loc)
	}
	rq := loc.Query().Get("return_query")
	if rq == "" || !strings.Contains(rq, "prompt=select_account") || !strings.Contains(rq, "_reauth=") {
		t.Fatalf("return_query = %q, want prompt=select_account preserved with signed _reauth demand", rq)
	}
	// Skipping login with the old session must not issue a code.
	bypass := e.get("/oauth/authorize?"+rq, cookie(c))
	if bLoc := location(t, bypass); bLoc.Path != "/auth/login" || bLoc.Query().Has("code") {
		t.Fatalf("skipped-login Location = %q, want /auth/login (no bypass)", bLoc)
	}
	// Real re-login mints one code and rejects replay.
	login := e.postForm("/auth/login", url.Values{
		"username": {"alice"}, "password": {"test-only-password"}, "return_query": {rq},
	}.Encode())
	freshCookie := cookieFromResponse(t, login)
	back := location(t, login)
	issued := e.get(back.String(), cookie(freshCookie))
	if got := location(t, issued); got.Host != "client.example" || got.Query().Get("code") == "" {
		t.Fatalf("post-login Location = %q, want a code", got)
	}
	replay := e.get(back.String(), cookie(freshCookie))
	if rLoc := location(t, replay); rLoc.Path != "/auth/login" || rLoc.Query().Has("code") {
		t.Fatalf("replayed select_account Location = %q, want /auth/login (single-use)", rLoc)
	}
}

// prompt=consent forces the approval page even when an approval is already
// stored; after an approve the same request issues a code without re-forcing
// consent (one-shot: the server-signed single-use consent binding proves the
// consent just completed and is consumed at issuance).
func TestAuthorizePromptConsentForcesApprovalEvenWhenStored(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	approveClient(t, e.store, "user-1", "client-a")
	// With a stored approval and no prompt, the code is issued directly.
	if rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, nil), cookie(c)); !strings.Contains(rec.Header().Get("Location"), "code=") {
		t.Fatalf("stored approval should skip consent, got %q", rec.Header().Get("Location"))
	}
	// prompt=consent forces the page despite the stored approval.
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"prompt": "consent"}), cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/consent" || loc.Host != "" {
		t.Fatalf("Location = %q, want the same-origin approval page despite a stored approval", loc)
	}
	// The carried return_query keeps prompt=consent (still outstanding) and
	// carries a server-signed consent demand (_consent), never a plain marker.
	page := e.get(loc.String(), cookie(c))
	if page.Code != http.StatusOK {
		t.Fatalf("approval page = %d %s", page.Code, page.Body.String())
	}
	f := consentFields(t, page.Body.String())
	if !strings.Contains(f.Get("return_query"), "prompt=consent") {
		t.Fatalf("return_query = %q, want prompt=consent preserved", f.Get("return_query"))
	}
	if !strings.Contains(f.Get("return_query"), "_consent=") {
		t.Fatalf("return_query = %q, want a server-signed consent demand", f.Get("return_query"))
	}
	f.Set("decision", "approve")
	approved := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if approved.Code != http.StatusFound {
		t.Fatalf("approve = %d %s", approved.Code, approved.Body.String())
	}
	// Post-approval authorize issues a code directly (no consent loop).
	done := e.get(approved.Header().Get("Location"), cookie(c))
	if got := location(t, done); got.Host != "client.example" || got.Query().Get("code") == "" || got.Path == "/auth/consent" {
		t.Fatalf("after approval Location = %q, want a code with no consent loop", got)
	}
}

// The consent-completion continuation is server-verified, not client-controlled:
// a stored approval combined with prompt=consent and an attacker-supplied
// _consent marker (the plain value the old design trusted) must STILL force the
// consent page, because the marker is not a signed, single-use binding.
func TestAuthorizePromptConsentIgnoresForgedConsentMarker(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	approveClient(t, e.store, "user-1", "client-a")
	// attacker appends a _consent value the old design would have honoured.
	q := authQuery("client-a", callback, map[string]string{"prompt": "consent"}) + "&_consent=done"
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/consent" || loc.Host != "" || loc.Query().Has("code") {
		t.Fatalf("Location = %q, want the consent page (forged marker ignored), never a code", loc)
	}
}

// prompt is strictly space-delimited ASCII: a whitespace-only value, a leading
// or trailing space, a doubled space, or a tab/Unicode separator is malformed
// and refused as invalid_request (never silently accepted by strings.Fields).
func TestAuthorizePromptRejectsWhitespaceSeparators(t *testing.T) {
	for _, tc := range []struct{ name, val string }{
		{"whitespace only", "   "},
		{"tab separated", "login	consent"},
		{"leading space", " login"},
		{"trailing space", "login "},
		{"doubled space", "login  consent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHandlerEnv(t)
			c := e.login(t)
			approveClient(t, e.store, "user-1", "client-a")
			rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{
				"prompt": tc.val, "state": "s-ws",
			}), cookie(c))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
			}
			loc := location(t, rec)
			if loc.Query().Get("error") != "invalid_request" || loc.Query().Get("state") != "s-ws" || loc.Query().Has("code") {
				t.Fatalf("Location = %q, want invalid_request with state and no code", loc)
			}
		})
	}
}

// prompt=login re-authenticates even when login is enabled and a fresh
// session exists; when login is DISABLED, the demanded re-authentication cannot
// be satisfied, so the request is refused (access_denied) instead of silently
// issuing a code that skips the demanded re-auth.
func TestAuthorizePromptLoginWithLoginDisabledRefused(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	approveClient(t, e.store, "user-1", "client-a")
	off := e.withoutLogin()
	rec := off.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"prompt": "login", "state": "s-reauth"}), cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Host != "client.example" || loc.Query().Get("error") != "access_denied" || loc.Query().Get("state") != "s-reauth" || loc.Query().Has("code") {
		t.Fatalf("Location = %q, want access_denied (re-auth unavailable), no code", loc)
	}
}

// Consent completion is strictly single-use: repeating the approval POST (even
// at a later timestamp) and replaying the completed continuation (including at
// the exact 15-minute expiry boundary) must never produce a second code.
func TestAuthorizePromptConsentSingleUseAndExpiryBoundary(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	approveClient(t, e.store, "user-1", "client-a")
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"prompt": "consent"}), cookie(c))
	page := e.get(location(t, rec).String(), cookie(c))
	if page.Code != http.StatusOK {
		t.Fatalf("consent page = %d", page.Code)
	}
	f := consentFields(t, page.Body.String())
	f.Set("decision", "approve")

	approved1 := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if approved1.Code != http.StatusFound {
		t.Fatalf("approve 1 = %d %s", approved1.Code, approved1.Body.String())
	}
	cont1 := approved1.Header().Get("Location")
	done1 := e.get(cont1, cookie(c))
	if got := location(t, done1); got.Host != "client.example" || got.Query().Get("code") == "" {
		t.Fatalf("first completion Location = %q, want a code", got)
	}

	// Repeating the exact approval POST at a later second must NOT mint a second
	// completion binding or code.
	e.clock.t = e.clock.t.Add(2 * time.Second)
	approved2 := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if approved2.Code != http.StatusFound {
		t.Fatalf("approve 2 = %d %s", approved2.Code, approved2.Body.String())
	}
	done2 := e.get(approved2.Header().Get("Location"), cookie(c))
	if got := location(t, done2); got.Path != "/auth/consent" || got.Query().Has("code") {
		t.Fatalf("repeated approve POST Location = %q, want /auth/consent (no second code)", got)
	}

	// Replaying the original completion URL immediately fails closed.
	replayNow := e.get(cont1, cookie(c))
	if got := location(t, replayNow); got.Query().Has("code") {
		t.Fatalf("immediate replay Location = %q, must not issue a code", got)
	}

	// Replaying the original completion URL at the exact 15-minute boundary must
	// also fail closed (token verification rejects elapsed >= TTL while the
	// spent record is retained past TTL).
	e.clock.t = e.clock.t.Add(session.ReauthTTL() - 2*time.Second)
	replayBoundary := e.get(cont1, cookie(c))
	if got := location(t, replayBoundary); got.Path != "/auth/consent" || got.Query().Has("code") {
		t.Fatalf("exact-boundary replay Location = %q, want /auth/consent (never a code)", got)
	}
}

// A consent demand minted for client B cannot be smuggled onto a consent form
// displaying client A to obtain a valid completion binding for client B.
func TestConsentRejectsForeignRequestDemand(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	// Register a second client.
	clB := oauth.Client{
		ID: "client-b", Name: "Client B", Public: true, AuthMethod: "none",
		RedirectURIs: []string{callback}, GrantTypes: []string{"authorization_code"},
	}
	if err := e.store.Clients().Create(context.Background(), clB); err != nil {
		t.Fatal(err)
	}
	approveClient(t, e.store, "user-1", "client-a")
	approveClient(t, e.store, "user-1", "client-b")

	// Obtain a real signed ConsentProof demand for client-b.
	recB := e.get("/oauth/authorize?"+authQuery("client-b", callback, map[string]string{"prompt": "consent"}), cookie(c))
	locB := location(t, recB)
	rqB, err := url.ParseQuery(locB.Query().Get("return_query"))
	if err != nil {
		t.Fatal(err)
	}
	demandB := rqB.Get("_consent")
	if demandB == "" {
		t.Fatalf("expected _consent demand for client-b, got %q", locB)
	}

	// Try rendering the consent form for client-a while smuggling client-b's demand.
	smuggled := authQuery("client-a", callback, map[string]string{"prompt": "consent"}) + "&_consent=" + url.QueryEscape(demandB)
	pageA := e.get("/auth/consent?return_query="+url.QueryEscape(smuggled), cookie(c))
	if pageA.Code != http.StatusOK {
		t.Fatalf("consent form A = %d %s", pageA.Code, pageA.Body.String())
	}
	f := consentFields(t, pageA.Body.String())
	if strings.Contains(f.Get("return_query"), "_consent=") {
		t.Fatalf("consent form for client-a kept foreign _consent demand: %q", f.Get("return_query"))
	}
	f.Set("decision", "approve")
	approvedA := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if approvedA.Code != http.StatusFound {
		t.Fatalf("approve A = %d", approvedA.Code)
	}
	if strings.Contains(approvedA.Header().Get("Location"), "_consent=") {
		t.Fatalf("approving client-a minted a consent binding: %q", approvedA.Header().Get("Location"))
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
