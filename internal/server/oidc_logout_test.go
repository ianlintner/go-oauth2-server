package server_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

const logoutRedirect = "https://client.example/logged-out"

const logoutRedirectQuery = "https://client.example/done?tenant=7"

type logoutEnv struct {
	h      http.Handler
	store  oauth.Store
	tokens *token.Service
	clock  *hClock
	keys   *jwt.KeySet
	deps   server.Deps
}

// newLogoutEnv builds the same wiring as production with a token service and
// two registered clients: client-logout has a post_logout_redirect_uri,
// client-a has only redirect_uris (to prove there is no fallback).
func newLogoutEnv(t *testing.T, conformance bool) *logoutEnv {
	t.Helper()
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	rnd := oauth.CryptoRandom{}
	hash := func(s string) string {
		h, e := secret.Hash(rnd, s)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	clients := []oauth.Client{
		{ID: "client-logout", SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic",
			RedirectURIs: []string{callback}, PostLogoutRedirectURIs: []string{logoutRedirect, logoutRedirectQuery},
			Scopes: []string{"openid"}, GrantTypes: []string{"authorization_code"}},
		{ID: "client-a", SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic",
			RedirectURIs: []string{callback}, Scopes: []string{"openid"}, GrantTypes: []string{"authorization_code"}},
	}
	for _, c := range clients {
		if err := st.Clients().Create(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Users().Create(ctx, oauth.User{ID: "user-1", Username: "alice", PasswordHash: hash("test-only-password"), Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	approveClient(t, st, "user-1", "client-logout", "openid")
	approveClient(t, st, "user-1", "client-a", "openid")

	clk := &hClock{t: time.Unix(1_700_000_000, 0).UTC()}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := jwt.NewKeySet(key)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := token.New(token.Config{
		Issuer: issuer, Store: st, Clock: clk, Random: rnd, Keys: ks,
		Signer:     jwt.NewSigner(ks, jwt.WithType(token.AccessTokenType)),
		Verifier:   jwt.NewVerifier(ks, jwt.WithRequiredType(token.AccessTokenType)),
		IDSigner:   jwt.NewSigner(ks),
		IDVerifier: jwt.NewVerifier(ks),
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authcode.New(authcode.Config{Store: st, Clock: clk, Random: rnd, Tokens: tokens, Issuer: issuer, TokenEndpoint: issuer + "/oauth/token"})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := session.New([]byte("0123456789abcdef0123456789abcdef"), clk, true, st.Sessions())
	if err != nil {
		t.Fatal(err)
	}
	deps := server.Deps{Service: svc, Sessions: sess, Issuer: issuer, Conformance: conformance, Tokens: tokens, Clients: st.Clients()}
	h := server.New(deps)
	return &logoutEnv{h: h, store: st, tokens: tokens, clock: clk, keys: ks, deps: deps}
}

// idTokenFor signs an ID token with the environment's real signing key. The
// claims can be altered to simulate a foreign issuer/audience or an expired
// hint; VerifyIDTokenHint deliberately does not enforce expiry.
func (e *logoutEnv) idTokenFor(t *testing.T, claims map[string]any) string {
	t.Helper()
	base := map[string]any{
		"iss": issuer, "sub": "user-1", "aud": "client-logout",
		"iat": e.clock.Now().Unix(), "exp": e.clock.Now().Add(time.Hour).Unix(),
	}
	for k, v := range claims {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	s, err := jwt.NewSigner(e.keys).Sign(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *logoutEnv) get(target string, opts ...reqOpt) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	for _, o := range opts {
		o(r)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func (e *logoutEnv) postForm(target, body string, opts ...reqOpt) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, o := range opts {
		o(r)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func (e *logoutEnv) login(t *testing.T) string {
	t.Helper()
	rec := e.postForm("/auth/login", "username=alice&password=test-only-password")
	if rec.Code >= 400 {
		t.Fatalf("login = %d %q", rec.Code, rec.Body.String())
	}
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("login set %d cookies", len(cs))
	}
	return cs[0].Name + "=" + cs[0].Value
}

func logoutGet(hint, clientID, redirect, state string) string {
	v := url.Values{}
	if hint != "" {
		v.Set("id_token_hint", hint)
	}
	if clientID != "" {
		v.Set("client_id", clientID)
	}
	if redirect != "" {
		v.Set("post_logout_redirect_uri", redirect)
	}
	if state != "" {
		v.Set("state", state)
	}
	return "/oauth/logout?" + v.Encode()
}

func assertInvalidRequest(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}
	b := jsonBody(t, rec)
	if b["error"] != "invalid_request" {
		t.Fatalf("error = %v, want invalid_request", b["error"])
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("an invalid request must never redirect, got %q", loc)
	}
}

func TestOIDCLogoutEndsSessionAndReturnsLoggedOutPage(t *testing.T) {
	e := newLogoutEnv(t, true)
	c := e.login(t)
	// No id_token_hint means the OP must ask the user to confirm.
	rec := e.get("/oauth/logout", cookie(c))
	if rec.Code != http.StatusOK {
		t.Fatalf("confirmation page = %d %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(strings.ToLower(rec.Body.String()), "confirm logout") {
		t.Fatalf("body = %q, want a confirmation page", rec.Body.String())
	}
	rec = e.postForm("/oauth/logout", url.Values{"csrf_token": {confirmationToken(t, rec.Body.String())}}.Encode(), cookie(c))
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "logged out") {
		t.Fatalf("body = %q, want logged out page", rec.Body.String())
	}
	if h := rec.Header().Get("X-Content-Type-Options"); h != "nosniff" {
		t.Fatalf("hardened headers missing: X-Content-Type-Options=%q", h)
	}
	if h := rec.Header().Get("Content-Security-Policy"); h == "" {
		t.Fatal("hardened headers missing: Content-Security-Policy")
	}
	if h := rec.Header().Get("Referrer-Policy"); h != "no-referrer" {
		t.Fatalf("hardened headers missing: Referrer-Policy=%q", h)
	}
	cs := rec.Result().Cookies()
	if len(cs) != 1 || cs[0].Value != "" || cs[0].MaxAge >= 0 || !cs[0].Secure {
		t.Fatalf("session cookie not cleared: %+v", cs)
	}
	// A copied cookie must be dead server-side too.
	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-logout", callback, nil), nil)
	r.Header.Set("Cookie", c)
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, r)
	if got := location(t, rr).Path; got != "/auth/login" {
		t.Fatalf("authorize after logout = %q, want /auth/login", got)
	}
}

func TestOIDCLogoutWorksWithoutASession(t *testing.T) {
	e := newLogoutEnv(t, true)
	if rec := e.get("/oauth/logout"); rec.Code != http.StatusOK {
		t.Fatalf("logout without a session = %d %q", rec.Code, rec.Body.String())
	}
}

func TestOIDCLogoutAcceptsValidHintAndReturnsStateOnRedirect(t *testing.T) {
	e := newLogoutEnv(t, true)
	c := e.login(t)
	hint := e.idTokenFor(t, nil)
	rec := e.get(logoutGet(hint, "", logoutRedirect, "s-post-logout"), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("logout = %d %q", rec.Code, rec.Body.String())
	}
	u := location(t, rec)
	if u.Scheme != "https" || u.Host != "client.example" || u.Path != "/logged-out" {
		t.Fatalf("redirect = %q, want exact registered URI", u.String())
	}
	if got := u.Query().Get("state"); got != "s-post-logout" {
		t.Fatalf("state = %q, want s-post-logout", got)
	}
	// Session must still end on the redirect path.
	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-logout", callback, nil), nil)
	r.Header.Set("Cookie", c)
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, r)
	if got := location(t, rr).Path; got != "/auth/login" {
		t.Fatalf("session survived logout redirect: %q", got)
	}
}

func TestOIDCLogoutAcceptsExpiredHint(t *testing.T) {
	e := newLogoutEnv(t, true)
	hint := e.idTokenFor(t, map[string]any{"exp": e.clock.Now().Add(-time.Hour).Unix()})
	rec := e.get(logoutGet(hint, "", logoutRedirect, ""))
	if rec.Code != http.StatusFound {
		t.Fatalf("expired-but-valid hint: status = %d %q", rec.Code, rec.Body.String())
	}
}

func TestOIDCLogoutRejectsBadSignatureAndWrongIssuer(t *testing.T) {
	e := newLogoutEnv(t, true)
	valid := e.idTokenFor(t, nil)
	mutated := valid[:len(valid)-3] + "AAA"
	if mutated == valid {
		t.Fatal("could not mutate the signature")
	}
	wrongIss := e.idTokenFor(t, map[string]any{"iss": "https://evil.example"})
	for _, tc := range []struct{ name, hint string }{
		{"bad signature", mutated},
		{"wrong issuer", wrongIss},
		{"garbage", "not-a-jwt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := e.get(logoutGet(tc.hint, "", logoutRedirect, ""))
			assertInvalidRequest(t, rec)
		})
	}
}

func TestOIDCLogoutRejectsForeignAudience(t *testing.T) {
	e := newLogoutEnv(t, true)
	hint := e.idTokenFor(t, map[string]any{"aud": "client-unregistered"})
	rec := e.get(logoutGet(hint, "", "", ""))
	assertInvalidRequest(t, rec)
	// And a redirect with a foreign aud must never be honoured either.
	rec = e.get(logoutGet(hint, "", logoutRedirect, ""))
	assertInvalidRequest(t, rec)
}

func TestOIDCLogoutRejectsClientIDMismatch(t *testing.T) {
	e := newLogoutEnv(t, true)
	hint := e.idTokenFor(t, nil)
	rec := e.get(logoutGet(hint, "client-a", logoutRedirect, ""))
	assertInvalidRequest(t, rec)
}

func TestOIDCLogoutRejectsUnregisteredAndPathExtendedRedirect(t *testing.T) {
	e := newLogoutEnv(t, true)
	hint := e.idTokenFor(t, nil)
	for _, target := range []string{
		"https://client.example/other",
		logoutRedirect + "/extra",
		logoutRedirect + "#fragment",
		"javascript:alert(1)",
	} {
		t.Run(target, func(t *testing.T) {
			rec := e.get(logoutGet(hint, "", target, "s-bad"))
			assertInvalidRequest(t, rec)
		})
	}
	// client-a has callback in redirect_uris but no post_logout_redirect_uris:
	// there is deliberately no fallback to redirect_uris.
	rec := e.get(logoutGet("", "client-a", callback, ""))
	assertInvalidRequest(t, rec)
}

func TestOIDCLogoutRequiresClientForRedirect(t *testing.T) {
	e := newLogoutEnv(t, true)
	rec := e.get(logoutGet("", "", logoutRedirect, "s-bad"))
	assertInvalidRequest(t, rec)
	// client_id alone identifies the client and a registered URI is honoured.
	rec = e.get(logoutGet("", "client-logout", logoutRedirect, "s-ok"))
	if rec.Code != http.StatusFound {
		t.Fatalf("client_id-only redirect = %d %q", rec.Code, rec.Body.String())
	}
	if got := location(t, rec).Query().Get("state"); got != "s-ok" {
		t.Fatalf("state = %q", got)
	}
}

func TestOIDCLogoutAcceptsIgnoredParameters(t *testing.T) {
	e := newLogoutEnv(t, true)
	hint := e.idTokenFor(t, nil)
	target := logoutGet(hint, "", logoutRedirect, "s1") + "&logout_hint=alice&ui_locales=en%20fr"
	if rec := e.get(target); rec.Code != http.StatusFound {
		t.Fatalf("logout with ignored params = %d %q", rec.Code, rec.Body.String())
	}
}

func TestOIDCLogoutPOSTAndCrossSiteRefusal(t *testing.T) {
	e := newLogoutEnv(t, true)
	c := e.login(t)
	hint := e.idTokenFor(t, nil)
	body := url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {logoutRedirect}, "state": {"s-form"}}.Encode()
	rec := e.postForm("/oauth/logout", body, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("POST logout = %d %q", rec.Code, rec.Body.String())
	}
	if got := location(t, rec).Query().Get("state"); got != "s-form" {
		t.Fatalf("POST state = %q", got)
	}

	c2 := e.login(t)
	rec = e.postForm("/oauth/logout", "", cookie(c2), header("Sec-Fetch-Site", "cross-site"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST = %d, want 403", rec.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-logout", callback, nil), nil)
	r.Header.Set("Cookie", c2)
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, r)
	if got := location(t, rr).Path; got == "/auth/login" {
		t.Fatal("a refused logout ended the session")
	}
}

// A relying party on another site (or a sibling subdomain) navigates the
// browser to the OP's logout endpoint with Sec-Fetch-Site cross-site/same-site.
// An identified RP must be able to log out on that legitimate navigation.
func TestOIDCLogoutAcceptsCrossSiteAndSameSiteNavigationWithHint(t *testing.T) {
	for _, site := range []string{"cross-site", "same-site"} {
		t.Run(site, func(t *testing.T) {
			e := newLogoutEnv(t, true)
			c := e.login(t)
			hint := e.idTokenFor(t, nil)
			rec := e.get(logoutGet(hint, "", logoutRedirect, "s-rp"), cookie(c), header("Sec-Fetch-Site", site))
			if rec.Code != http.StatusFound {
				t.Fatalf("GET %s logout = %d %q", site, rec.Code, rec.Body.String())
			}
			if got := location(t, rec).Query().Get("state"); got != "s-rp" {
				t.Fatalf("state = %q", got)
			}
			// The session must really be gone.
			r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-logout", callback, nil), nil)
			r.Header.Set("Cookie", c)
			rr := httptest.NewRecorder()
			e.h.ServeHTTP(rr, r)
			if got := location(t, rr).Path; got != "/auth/login" {
				t.Fatalf("session survived %s logout: %q", site, got)
			}
		})
	}
}

// A cross-site POST carrying only a registered client_id is NOT proof that
// the user asked to log out: a bare client_id is public and can be supplied
// by an attacker. It must be confirmed even though it is a form post.
func TestOIDCLogoutCrossSitePOSTWithClientOnlyRequiresConfirmation(t *testing.T) {
	e := newLogoutEnv(t, true)
	c := e.login(t)
	body := url.Values{"client_id": {"client-logout"}, "post_logout_redirect_uri": {logoutRedirect}, "state": {"s-rp"}}.Encode()
	rec := e.get(logoutGet("", "client-logout", logoutRedirect, "s-rp"), cookie(c), header("Sec-Fetch-Site", "cross-site"))
	if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Body.String()), "confirm logout") {
		t.Fatalf("cross-site GET with client_id only = %d %q, want confirmation", rec.Code, rec.Body.String())
	}
	assertSessionLive(t, e, c)
	// A POST without the confirmation token must not work, whether cross-site
	// or same-origin.
	rec = e.postForm("/oauth/logout", body, cookie(c), header("Sec-Fetch-Site", "cross-site"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST without token = %d, want 403", rec.Code)
	}
	assertSessionLive(t, e, c)
	rec = e.postForm("/oauth/logout", body, cookie(c), header("Sec-Fetch-Site", "same-origin"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("same-origin POST without token = %d, want 403", rec.Code)
	}
	assertSessionLive(t, e, c)
	// The confirmation form preserves the RP values and, once confirmed,
	// honours the registered URI and state.
	confRec := e.get(logoutGet("", "client-logout", logoutRedirect, "s-rp"), cookie(c))
	bodyWithToken := url.Values{
		"csrf_token": {confirmationToken(t, confRec.Body.String())},
		"client_id":  {"client-logout"}, "post_logout_redirect_uri": {logoutRedirect}, "state": {"s-rp"},
	}.Encode()
	rec = e.postForm("/oauth/logout", bodyWithToken, cookie(c), header("Sec-Fetch-Site", "same-origin"))
	if rec.Code != http.StatusFound || location(t, rec).Query().Get("state") != "s-rp" {
		t.Fatalf("confirmed client-only logout = %d %q", rec.Code, rec.Body.String())
	}
	assertSessionDead(t, e, c)
}

// An ID token is proof of RP identity, not proof that it belongs to the
// current browser session. A valid hint naming another user (or another
// session via sid) must not silently end this session.
func TestOIDCLogoutRequiresHintMatchingCurrentSession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{"different subject", map[string]any{"sub": "attacker"}},
		{"different sid", map[string]any{"sid": "someone-else"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLogoutEnv(t, true)
			c := e.login(t)
			hint := e.idTokenFor(t, tc.claims)
			rec := e.get(logoutGet(hint, "", logoutRedirect, "s-rp"), cookie(c), header("Sec-Fetch-Site", "cross-site"))
			if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Body.String()), "confirm logout") {
				t.Fatalf("mismatched hint = %d %q, want confirmation", rec.Code, rec.Body.String())
			}
			assertSessionLive(t, e, c)
		})
	}
}

// The confirmation form must carry the RP identity resolved from the hint,
// even when the raw request had no client_id. Otherwise a user who confirms
// a mismatched-hint logout gets a 400 and stays signed in.
func TestOIDCLogoutConfirmationFromMismatchedHintOnlyPreservesClient(t *testing.T) {
	e := newLogoutEnv(t, true)
	c := e.login(t)
	hint := e.idTokenFor(t, map[string]any{"sid": "stale-session-sid"})
	rec := e.get(logoutGet(hint, "", logoutRedirect, "s-rp"), cookie(c), header("Sec-Fetch-Site", "cross-site"))
	if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Body.String()), "confirm logout") {
		t.Fatalf("mismatched hint = %d %q, want confirmation", rec.Code, rec.Body.String())
	}
	assertSessionLive(t, e, c)
	page := rec.Body.String()
	if !strings.Contains(page, `name="client_id" value="client-logout"`) {
		t.Fatalf("confirmation page does not carry the resolved client_id: %q", page)
	}
	body := url.Values{
		"csrf_token":               {confirmationToken(t, page)},
		"client_id":                {"client-logout"},
		"post_logout_redirect_uri": {logoutRedirect},
		"state":                    {"s-rp"},
	}.Encode()
	rec = e.postForm("/oauth/logout", body, cookie(c), header("Sec-Fetch-Site", "same-origin"))
	if rec.Code != http.StatusFound {
		t.Fatalf("confirmed hint-only logout = %d %q", rec.Code, rec.Body.String())
	}
	if got := location(t, rec).Query().Get("state"); got != "s-rp" {
		t.Fatalf("state = %q", got)
	}
	assertSessionDead(t, e, c)
}

// A request with no Sec-Fetch-Site header (older or non-browser clients) is
// treated the same as any other unidentified request: the user confirms.
func TestOIDCLogoutWithoutFetchSiteRequiresConfirmationWithSession(t *testing.T) {
	e := newLogoutEnv(t, true)
	c := e.login(t)
	rec := e.get("/oauth/logout", cookie(c))
	if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Body.String()), "confirm logout") {
		t.Fatalf("no Sec-Fetch-Site logout = %d %q, want confirmation", rec.Code, rec.Body.String())
	}
	assertSessionLive(t, e, c)
}

func TestOIDCLogoutAcceptsHintWithMatchingSID(t *testing.T) {
	e := newLogoutEnv(t, true)
	c := e.login(t)
	// The public sid is carried in the cookie; obtain it through a fresh
	// authorization code redemption, which puts it in the ID token claims.
	sid := publicSIDForSession(t, e, c)
	hint := e.idTokenFor(t, map[string]any{"sid": sid})
	rec := e.get(logoutGet(hint, "", logoutRedirect, "s-rp"), cookie(c), header("Sec-Fetch-Site", "cross-site"))
	if rec.Code != http.StatusFound {
		t.Fatalf("matching sid hint logout = %d %q", rec.Code, rec.Body.String())
	}
	assertSessionDead(t, e, c)
}

// Without an RP identity, an untrusted cross-site request must not end the
// session: show a confirmation page with a session-bound, same-origin form.
func TestOIDCLogoutCrossSiteWithoutIdentityRequiresConfirmation(t *testing.T) {
	e := newLogoutEnv(t, true)
	c := e.login(t)
	rec := e.get("/oauth/logout", cookie(c), header("Sec-Fetch-Site", "cross-site"))
	if rec.Code != http.StatusOK {
		t.Fatalf("confirmation page = %d %q", rec.Code, rec.Body.String())
	}
	page := rec.Body.String()
	if !strings.Contains(strings.ToLower(page), "confirm logout") {
		t.Fatalf("body = %q, want a confirmation page", page)
	}
	if cs := rec.Result().Cookies(); len(cs) != 0 {
		t.Fatalf("confirmation page cleared the session cookie: %+v", cs)
	}
	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-logout", callback, nil), nil)
	r.Header.Set("Cookie", c)
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, r)
	if got := location(t, rr).Path; got == "/auth/login" {
		t.Fatal("confirmation page ended the session")
	}
	// A POST without the session-bound token must never end the session,
	// including a same-origin POST (the confirmation token is checked on all
	// POSTs that need confirmation).
	rec = e.postForm("/oauth/logout", url.Values{}.Encode(), cookie(c), header("Sec-Fetch-Site", "same-origin"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("same-origin POST without token = %d, want 403", rec.Code)
	}
	assertSessionLive(t, e, c)
	token := confirmationToken(t, page)
	rec = e.postForm("/oauth/logout", url.Values{"csrf_token": {token}}.Encode(), cookie(c), header("Sec-Fetch-Site", "same-origin"))
	if rec.Code != http.StatusOK {
		t.Fatalf("confirmed logout = %d %q", rec.Code, rec.Body.String())
	}
	rr = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-logout", callback, nil), nil)
	r.Header.Set("Cookie", c)
	e.h.ServeHTTP(rr, r)
	if got := location(t, rr).Path; got != "/auth/login" {
		t.Fatalf("confirmed logout left session live: %q", got)
	}
}

func publicSIDForSession(t *testing.T, e *logoutEnv, cookiePair string) string {
	t.Helper()
	name, value, _ := strings.Cut(cookiePair, "=")
	r := httptest.NewRequest(http.MethodGet, "/oauth/logout", nil)
	r.AddCookie(&http.Cookie{Name: name, Value: value})
	info, ok := e.deps.Sessions.Lookup(r)
	if !ok {
		t.Fatal("no live session")
	}
	return info.PublicID
}

func assertSessionLive(t *testing.T, e *logoutEnv, c string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-logout", callback, nil), nil)
	r.Header.Set("Cookie", c)
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, r)
	if got := location(t, rr).Path; got == "/auth/login" {
		t.Fatal("session was ended without confirmation")
	}
}

func assertSessionDead(t *testing.T, e *logoutEnv, c string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-logout", callback, nil), nil)
	r.Header.Set("Cookie", c)
	rr := httptest.NewRecorder()
	e.h.ServeHTTP(rr, r)
	if got := location(t, rr).Path; got != "/auth/login" {
		t.Fatalf("session survived logout: %q", got)
	}
}

func confirmationToken(t *testing.T, page string) string {
	t.Helper()
	const name = `name="csrf_token" value="`
	i := strings.Index(page, name)
	if i < 0 {
		t.Fatal("no confirmation token in page")
	}
	rest := page[i+len(name):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatal("unterminated confirmation token")
	}
	return html.UnescapeString(rest[:j])
}

func TestOIDCLogoutUnsupportedMethodsAndMounting(t *testing.T) {
	e := newLogoutEnv(t, true)
	r := httptest.NewRequest(http.MethodPut, "/oauth/logout", nil)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /oauth/logout = %d, want 405", rec.Code)
	}
	if rec := newLogoutEnv(t, false).get("/oauth/logout"); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /oauth/logout outside conformance = %d, want 404", rec.Code)
	}
}

func TestOIDCLogoutAppendsStateWithoutLosingQuery(t *testing.T) {
	e := newLogoutEnv(t, true)
	hint := e.idTokenFor(t, nil)
	rec := e.get(logoutGet(hint, "", logoutRedirectQuery, "s-query"))
	if rec.Code != http.StatusFound {
		t.Fatalf("logout = %d %q", rec.Code, rec.Body.String())
	}
	u := location(t, rec)
	if u.Query().Get("tenant") != "7" || u.Query().Get("state") != "s-query" {
		t.Fatalf("redirect = %q, want tenant=7 and state=s-query", u.String())
	}
}

func TestOIDCLogoutAcceptsClientIDFromMultiAudienceHint(t *testing.T) {
	e := newLogoutEnv(t, true)
	hint := e.idTokenFor(t, map[string]any{"aud": []any{"client-logout", "client-a"}})
	rec := e.get(logoutGet(hint, "client-a", callback, "s1"))
	assertInvalidRequest(t, rec) // client-a has no post_logout_redirect_uris
	rec = e.get(logoutGet(hint, "client-a", "", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("client_id matching a second registered audience = %d %q", rec.Code, rec.Body.String())
	}
}

type recordingNotifier struct{ called int }

func (n *recordingNotifier) NotifyLogout(_ http.ResponseWriter, _ *http.Request, _ *server.LogoutInfo) {
	n.called++
}

func TestOIDCLogoutNotifierHookRunsAfterSessionEnd(t *testing.T) {
	e := newLogoutEnv(t, true)
	n := &recordingNotifier{}
	d := e.deps
	d.LogoutNotifier = n
	e.h = server.New(d)
	c := e.login(t)
	if rec := e.get(logoutGet(e.idTokenFor(t, nil), "", "", ""), cookie(c)); rec.Code != http.StatusOK {
		t.Fatalf("logout = %d", rec.Code)
	}
	if n.called != 1 {
		t.Fatalf("notifier calls = %d, want 1", n.called)
	}
	// A rejected request must not notify: it does not end the session.
	before := n.called
	if rec := e.get(logoutGet("bogus", "", logoutRedirect, "")); rec.Code != http.StatusBadRequest {
		t.Fatalf("rejected logout = %d", rec.Code)
	}
	if n.called != before {
		t.Fatalf("rejected logout notified: %d -> %d", before, n.called)
	}
}

func TestOIDCLogoutDiscoveryAdvertisesOnlyWhenMounted(t *testing.T) {
	on := newLogoutEnv(t, true)
	doc := jsonBody(t, on.get("/.well-known/openid-configuration"))
	if got := doc["end_session_endpoint"]; got != issuer+"/oauth/logout" {
		t.Fatalf("end_session_endpoint = %v, want %s", got, issuer+"/oauth/logout")
	}
	// RFC 8414 metadata does not carry the OIDC member.
	rfc := jsonBody(t, on.get("/.well-known/oauth-authorization-server"))
	if _, ok := rfc["end_session_endpoint"]; ok {
		t.Fatal("RFC 8414 metadata must not advertise end_session_endpoint")
	}
	off := newLogoutEnv(t, false)
	doc = jsonBody(t, off.get("/.well-known/openid-configuration"))
	if _, ok := doc["end_session_endpoint"]; ok {
		t.Fatalf("end_session_endpoint advertised while endpoint is not mounted: %v", doc["end_session_endpoint"])
	}
}
