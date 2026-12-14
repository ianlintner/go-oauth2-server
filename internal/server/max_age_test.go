package server_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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

// OIDC Core §3.1.2.1 max_age handling at the authorization endpoint.

// maxAuthTokenEnv is a handlerEnv whose token service mints and verifies signed
// id_tokens, so tests can assert the auth_time claim actually reaches the
// redeemed token (the "when max_age is used the id_token MUST include
// auth_time" requirement).
type maxAuthTokenEnv struct {
	*handlerEnv
	tokens *token.Service
}

func newMaxAuthEnv(t *testing.T) *maxAuthTokenEnv {
	t.Helper()
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rnd := oauth.CryptoRandom{}
	ctx := context.Background()
	hash := func(s string) string {
		h, e := secret.Hash(rnd, s)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	for _, c := range []oauth.Client{
		{ID: "client-a", SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic", RedirectURIs: []string{callback}, Scopes: []string{"openid"}, GrantTypes: []string{"authorization_code"}},
	} {
		if err := st.Clients().Create(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Users().Create(ctx, oauth.User{ID: "user-1", Username: "alice", PasswordHash: hash("test-only-password"), Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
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
		Signer: jwt.NewSigner(ks, jwt.WithType(token.AccessTokenType)), Verifier: jwt.NewVerifier(ks, jwt.WithRequiredType(token.AccessTokenType)),
		IDSigner: jwt.NewSigner(ks), IDVerifier: jwt.NewVerifier(ks),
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
	deps := server.Deps{Service: svc, Sessions: sess, Issuer: issuer, Conformance: true, Clock: clk, Tokens: tokens}
	h := server.New(deps)
	return &maxAuthTokenEnv{handlerEnv: &handlerEnv{h: h, store: st, clock: clk, deps: deps, sess: sess}, tokens: tokens}
}

// redeemAuthorizes a code at the token endpoint and returns the verified
// auth_time claim (the id_token of a max_age request must carry it).
func (e *maxAuthTokenEnv) redeemAuthTime(t *testing.T, code string) int64 {
	t.Helper()
	tr := e.postForm("/oauth/token", codeForm(code, "scope", "openid"), basic("client-a", "test-only-secret"))
	if tr.Code != http.StatusOK {
		t.Fatalf("token = %d %q", tr.Code, tr.Body.String())
	}
	body := jsonBody(t, tr)
	idt, _ := body["id_token"].(string)
	if idt == "" {
		t.Fatalf("no id_token in %v", body)
	}
	claims, err := e.tokens.VerifyIDTokenHint(context.Background(), idt)
	if err != nil {
		t.Fatal(err)
	}
	authTime, ok := claims["auth_time"].(float64)
	if !ok {
		t.Fatalf("auth_time claim missing from %v", claims)
	}
	return int64(authTime)
}

// A fresh session satisfies a generous max_age directly: no login detour, a
// code is issued, and the redeemed id_token's auth_time is the login time.
func TestAuthorizeMaxAgeFreshSessionIssuesCode(t *testing.T) {
	e := newMaxAuthEnv(t)
	c := e.login(t)
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"max_age": "3600", "scope": "openid"}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	code := loc.Query().Get("code")
	if !strings.HasPrefix(loc.String(), callback+"?") || code == "" {
		t.Fatalf("Location = %q, want callback?code=...", loc)
	}
	if got := e.redeemAuthTime(t, code); got != e.clock.t.Unix() {
		t.Fatalf("auth_time = %d, want login time %d", got, e.clock.t.Unix())
	}
}

// A session older than max_age forces re-authentication. The carried query
// keeps max_age (so a replay cannot mint a fresh token for a stale session)
// and carries a signed re-authentication proof; the code issued after the
// fresh login binds the NEW login's auth_time.
func TestAuthorizeMaxAgeStaleSessionReauthenticates(t *testing.T) {
	e := newMaxAuthEnv(t)
	c := e.login(t)
	loginTime := e.clock.t
	// The session was created at clock time 1_700_000_000; advance past
	// max_age so it is stale.
	e.clock.t = e.clock.t.Add(2 * time.Hour)

	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"max_age": "3600", "scope": "openid"}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if loc.Path != "/auth/login" || loc.Host != "" || strings.Contains(loc.String(), "code=") {
		t.Fatalf("Location = %q, want the login page and no code", loc)
	}
	// The carried query must KEEP max_age (freshness survives the round trip)
	// and carry the signed re-authentication proof.
	rq := loc.Query().Get("return_query")
	if rq == "" || !strings.Contains(rq, "max_age=3600") || !strings.Contains(rq, "_reauth=") {
		t.Fatalf("return_query = %q, want max_age and _reauth carried", rq)
	}

	// Re-presenting the SAME carried query with the ORIGINAL stale cookie must
	// re-authenticate again — a replay cannot mint a code for a stale session.
	replay := e.get("/oauth/authorize?"+rq, cookie(c))
	if replay.Code != http.StatusFound {
		t.Fatalf("replay = %d %q", replay.Code, replay.Body.String())
	}
	if got := location(t, replay); got.Path != "/auth/login" || strings.Contains(got.String(), "code=") {
		t.Fatalf("replay of the carried query with a stale cookie = %q, want another login detour", got)
	}

	// Re-login (a new session) and carry the request through to a code whose
	// auth_time is the NEW login time.
	c2 := e.login(t)
	newLoginTime := e.clock.t
	rec = e.get("/oauth/authorize?"+rq, cookie(c2))
	if rec.Code != http.StatusFound {
		t.Fatalf("carried authorize = %d %q", rec.Code, rec.Body.String())
	}
	got := location(t, rec)
	code := got.Query().Get("code")
	if !strings.HasPrefix(got.String(), callback+"?") || code == "" {
		t.Fatalf("carried request Location = %q, want a code", got)
	}
	if newLoginTime.Equal(loginTime) {
		t.Fatal("re-login did not advance the injected clock")
	}
	if gotAt := e.redeemAuthTime(t, code); gotAt != newLoginTime.Unix() {
		t.Fatalf("auth_time = %d, want NEW login time %d", gotAt, newLoginTime.Unix())
	}
}

// max_age=0 with a freshly authenticated session issues a code after exactly
// one login round trip (the runner's session:create flow): the anonymous
// authorize is sent to login, the login redirect carries the signed proof back
// to authorize, and the fresh session satisfies max_age=0 without looping.
func TestAuthorizeMaxAgeZeroFreshSessionDoesNotLoop(t *testing.T) {
	e := newMaxAuthEnv(t)
	// Anonymous GET authorize (session: create) → login detour.
	rec := e.get("/oauth/authorize?" + authQuery("client-a", callback, map[string]string{"max_age": "0", "scope": "openid"}))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if loc.Path != "/auth/login" {
		t.Fatalf("Location = %q, want the login page", loc)
	}
	rq := loc.Query().Get("return_query")
	if rq == "" || !strings.Contains(rq, "max_age=0") || !strings.Contains(rq, "_reauth=") {
		t.Fatalf("return_query = %q, want max_age=0 and _reauth", rq)
	}

	// Post credentials WITHOUT return_query (the runner's login POST carries
	// only username+password), forwarding the pending-return cookie the
	// authorize endpoint set. The login handler must recover the max_age
	// request from that cookie and redirect back to authorize carrying the
	// signed proof — the fresh session then satisfies max_age=0 with no second
	// login detour.
	pendingCookie := cookieFromResponse(t, rec)
	login := e.postForm("/auth/login", url.Values{"username": {"alice"}, "password": {"test-only-password"}}.Encode(), cookie(pendingCookie))
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %q", login.Code, login.Body.String())
	}
	back := location(t, login)
	if back.Path != "/oauth/authorize" {
		t.Fatalf("login redirect = %q, want back to authorize", back)
	}
	if !strings.Contains(back.String(), "_reauth=") {
		t.Fatalf("login redirect %q lost the re-auth proof", back)
	}
	final := e.get(back.String(), cookie(cookieFromResponse(t, login)))
	if final.Code != http.StatusFound {
		t.Fatalf("carried authorize = %d %q", final.Code, final.Body.String())
	}
	got := location(t, final)
	code := got.Query().Get("code")
	if !strings.HasPrefix(got.String(), callback+"?") || code == "" {
		t.Fatalf("Location = %q, want a code with no second login detour", got)
	}
}

// cookieFromResponse returns the first Set-Cookie from a recorder as a single
// "name=value" Cookie header value, or "" when none.
func cookieFromResponse(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	cs := rec.Result().Cookies()
	if len(cs) == 0 {
		return ""
	}
	return cs[0].Name + "=" + cs[0].Value
}

// max_age=0 is equivalent to prompt=login: a pre-existing session (not bound to
// this flow by a re-authentication proof) must re-authenticate, even when it
// shares the current second with the injected clock. The fresh login then
// satisfies it and mints a code.
func TestAuthorizeMaxAgeZeroForcesReauthOfExistingSession(t *testing.T) {
	e := newMaxAuthEnv(t)
	c := e.login(t)
	// The pre-existing session was created at the same clock instant we will
	// authorize at: without the proof it must still re-authenticate.
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"max_age": "0", "scope": "openid"}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := location(t, rec)
	if loc.Path != "/auth/login" || strings.Contains(loc.String(), "code=") {
		t.Fatalf("Location = %q, want the login page (max_age=0 ≡ prompt=login)", loc)
	}
	rq := loc.Query().Get("return_query")
	if rq == "" || !strings.Contains(rq, "max_age=0") || !strings.Contains(rq, "_reauth=") {
		t.Fatalf("return_query = %q, want max_age=0 and _reauth carried", rq)
	}
	// A fresh login completes the re-authentication and issues a code.
	c2 := e.login(t)
	e.clock.t = e.clock.t.Add(time.Second) // cross a second boundary: still fine (proof).
	rec = e.get("/oauth/authorize?"+rq, cookie(c2))
	if rec.Code != http.StatusFound {
		t.Fatalf("carried authorize = %d %q", rec.Code, rec.Body.String())
	}
	if got := location(t, rec); !strings.HasPrefix(got.String(), callback+"?") || got.Query().Get("code") == "" {
		t.Fatalf("Location = %q, want a code", got)
	}
}

// max_age=0 with a stale session and prompt=none reports login_required with
// state and iss rather than showing a login page.
func TestAuthorizeMaxAgeZeroPromptNoneStaleSessionLoginRequired(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	e.clock.t = e.clock.t.Add(2 * time.Hour)
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{
		"max_age": "0", "prompt": "none", "state": "s-max-none",
	}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") ||
		loc.Query().Get("error") != "login_required" ||
		loc.Query().Get("state") != "s-max-none" ||
		loc.Query().Get("iss") == "" {
		t.Fatalf("Location = %q, want callback with error=login_required, state and iss", loc)
	}
}

// Malformed max_age values are rejected as invalid_request, redirected with
// state and iss. This includes a leading '+' or '-0', which strconv would
// otherwise accept. An empty value is treated as absent per RFC 6749 §3.1
// (ParseParams drops empty values), so it does not error.
func TestAuthorizeMaxAgeMalformed(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  string
	}{
		{"negative", "-1"},
		{"fraction", "1.5"},
		{"non-numeric", "abc"},
		{"huge", "99999999999999999999999999999999"},
		{"leading plus", "+3600"},
		{"negative zero", "-0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHandlerEnv(t)
			c := e.login(t)
			rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{
				"max_age": tc.val, "state": "s-bad",
			}), cookie(c))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302", rec.Code)
			}
			loc := location(t, rec)
			if loc.Query().Get("error") != "invalid_request" ||
				loc.Query().Get("state") != "s-bad" ||
				loc.Query().Get("iss") == "" {
				t.Fatalf("Location = %q, want invalid_request with state and iss", loc)
			}
		})
	}
}

// max_age with no value is omitted (RFC 6749 §3.1), so it is not enforced and
// a fresh session just gets a code.
func TestAuthorizeMaxAgeEmptyIsAbsent(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	q := authQuery("client-a", callback, nil) + "&max_age="
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") || loc.Query().Get("code") == "" {
		t.Fatalf("Location = %q, want a code (max_age= is omitted)", loc)
	}
}

// A pushed authorization request carrying max_age must enforce the elapsed
// bound against the session, not the push time: a session authenticated after
// the push but older than max_age is stale. A fresh login (bound by the signed
// proof) then satisfies it and issues a code whose auth_time is the new login.
func TestAuthorizePushedMaxAgeRoundTrip(t *testing.T) {
	e := newExtEnv(t, false)
	rec := e.postForm("/oauth/par", parBody(map[string]string{"max_age": "5"}), basic("client-a", parPass))
	if rec.Code != 201 {
		t.Fatalf("par = %d %s", rec.Code, rec.Body.String())
	}
	ru := decode(t, rec)["request_uri"].(string)

	// A session authenticated 10s ago (after the push, but older than
	// max_age=5) is stale: push time must not mask the elapsed bound.
	c := e.login(t)
	e.clock.t = e.clock.t.Add(10 * time.Second)

	q := url.Values{"client_id": {"client-a"}, "request_uri": {ru}}.Encode()
	rec = e.get("/oauth/authorize?"+q, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize with stale session = %d %s", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if loc.Path != "/auth/login" || loc.Host != "" {
		t.Fatalf("Location = %q, want the login page", loc)
	}
	rq := loc.Query().Get("return_query")
	if rq == "" || !strings.Contains(rq, "request_uri=") || !strings.Contains(rq, "_reauth=") {
		t.Fatalf("return_query = %q, want request_uri and _reauth preserved", rq)
	}

	// Fresh login satisfies the pushed max_age: the request_uri is
	// re-presented after login and redeems into a code.
	c2 := e.login(t)
	rec = e.get("/oauth/authorize?"+rq, cookie(c2))
	if rec.Code != http.StatusFound {
		t.Fatalf("carried authorize = %d %s", rec.Code, rec.Body.String())
	}
	if got := location(t, rec); !strings.HasPrefix(got.String(), callback+"?") || got.Query().Get("code") == "" {
		t.Fatalf("carried request Location = %q, want a code", got)
	}
}

// A pushed request with prompt=none and a stale session returns login_required
// to the pushed redirect URI (with state and iss) instead of an interactive
// login — prompt=none is preserved end-to-end through the pushed request.
func TestAuthorizePushedMaxAgePromptNoneLoginRequired(t *testing.T) {
	e := newExtEnv(t, false)
	rec := e.postForm("/oauth/par", parBody(map[string]string{"max_age": "5", "prompt": "none"}), basic("client-a", parPass))
	if rec.Code != 201 {
		t.Fatalf("par = %d %s", rec.Code, rec.Body.String())
	}
	ru := decode(t, rec)["request_uri"].(string)

	c := e.login(t)
	e.clock.t = e.clock.t.Add(10 * time.Second)

	q := url.Values{"client_id": {"client-a"}, "request_uri": {ru}}.Encode()
	rec = e.get("/oauth/authorize?"+q, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize = %d %s", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") ||
		loc.Query().Get("error") != "login_required" ||
		loc.Query().Get("state") != "s-par" ||
		loc.Query().Get("iss") == "" {
		t.Fatalf("Location = %q, want callback with error=login_required, state and iss", loc)
	}
}
