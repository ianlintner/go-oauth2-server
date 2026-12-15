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

	// Re-login through the login round trip (posting credentials with the
	// pending-return cookie the authorize endpoint set) and follow the
	// redirect back: the freshly-bound session satisfies the request and the
	// code's auth_time is the NEW login time.
	pendingCookie := cookieFromResponse(t, rec)
	login := e.postForm("/auth/login", url.Values{"username": {"alice"}, "password": {"test-only-password"}}.Encode(), cookie(pendingCookie))
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %q", login.Code, login.Body.String())
	}
	newLoginTime := e.clock.t
	if newLoginTime.Equal(loginTime) {
		t.Fatal("re-login did not advance the injected clock")
	}
	back := location(t, login)
	rec = e.get(back.String(), cookie(cookieFromResponse(t, login)))
	if rec.Code != http.StatusFound {
		t.Fatalf("carried authorize = %d %q", rec.Code, rec.Body.String())
	}
	got := location(t, rec)
	code := got.Query().Get("code")
	if !strings.HasPrefix(got.String(), callback+"?") || code == "" {
		t.Fatalf("carried request Location = %q, want a code", got)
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
	// A fresh login through the login round trip binds the demand to this new
	// session; the carried request then issues a code.
	pendingCookie := cookieFromResponse(t, rec)
	login := e.postForm("/auth/login", url.Values{"username": {"alice"}, "password": {"test-only-password"}}.Encode(), cookie(pendingCookie))
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %q", login.Code, login.Body.String())
	}
	back := location(t, login)
	rec = e.get(back.String(), cookie(cookieFromResponse(t, login)))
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

	// Fresh login through the login round trip binds the demand to this new
	// session: the request_uri is re-presented after login and redeems a code.
	pendingCookie := cookieFromResponse(t, rec)
	login := e.postForm("/auth/login", url.Values{"username": {"alice"}, "password": {"test-only-password"}}.Encode(), cookie(pendingCookie))
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %s", login.Code, login.Body.String())
	}
	back := location(t, login)
	rec = e.get(back.String(), cookie(cookieFromResponse(t, login)))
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

// A positive max_age is re-checked at issuance, not only at the login: a
// session that goes stale while the resource owner dallies on the consent page
// must re-authenticate instead of minting a code whose auth_time is already
// past the bound.
func TestAuthorizeMaxAgeRechecksAfterConsentDelay(t *testing.T) {
	e := newMaxAuthEnv(t)
	// An unapproved user so the request detours to consent.
	c := e.newUser(t, "user-2", "bob")
	q := authQuery("client-a", callback, map[string]string{"max_age": "5", "scope": "openid"})

	// Fresh session satisfies the bound; the missing approval sends us to
	// consent instead of a code.
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := location(t, rec)
	if loc.Path != "/auth/consent" {
		t.Fatalf("Location = %q, want the consent page", loc)
	}

	// The resource owner waits long enough to outlive max_age=5.
	e.clock.t = e.clock.t.Add(10 * time.Second)
	page := e.get(loc.String(), cookie(c))
	if page.Code != http.StatusOK {
		t.Fatalf("consent page = %d", page.Code)
	}
	f := consentFields(t, page.Body.String())
	f.Set("decision", "approve")
	approved := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if approved.Code != http.StatusFound {
		t.Fatalf("approve = %d %q", approved.Code, approved.Body.String())
	}
	// The post-consent authorize must re-authenticate: the session is now
	// older than max_age, so it goes back to login, never to a code.
	back := e.get(location(t, approved).String(), cookie(c))
	if back.Code != http.StatusFound {
		t.Fatalf("post-consent authorize = %d %q", back.Code, back.Body.String())
	}
	if got := location(t, back); got.Path != "/auth/login" || strings.Contains(got.String(), "code=") {
		t.Fatalf("post-consent Location = %q, want a login detour (stale), never a code", got)
	}
}

// prompt=none with a fresh session but no stored approval must not show the
// consent page: it reports consent_required to the validated redirect URI.
func TestAuthorizeMaxAgePromptNoneMissingApprovalConsentRequired(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.newUser(t, "user-2", "bob")
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{
		"max_age": "3600", "prompt": "none", "state": "s-none-consent",
	}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") ||
		loc.Query().Get("error") != "consent_required" ||
		loc.Query().Get("state") != "s-none-consent" ||
		loc.Query().Get("iss") == "" {
		t.Fatalf("Location = %q, want callback with error=consent_required, state and iss", loc)
	}
}

// A PAR request with max_age=0 and no stored approval must preserve the
// re-authentication binding across the consent detour: login once, approve,
// and the request redeems into a code without a second login.
func TestAuthorizePushedMaxAgeZeroConsentDoesNotReLogin(t *testing.T) {
	e := newExtEnv(t, false)
	rec := e.postForm("/oauth/par", parBody(map[string]string{"max_age": "0"}), basic("client-a", parPass))
	if rec.Code != 201 {
		t.Fatalf("par = %d %s", rec.Code, rec.Body.String())
	}
	ru := decode(t, rec)["request_uri"].(string)

	// A user with no stored approval for client-a.
	c := e.newUser(t, "user-2", "bob")
	q := url.Values{"client_id": {"client-a"}, "request_uri": {ru}}.Encode()
	rec = e.get("/oauth/authorize?"+q, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize = %d %s", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if loc.Path != "/auth/login" {
		t.Fatalf("Location = %q, want the login page (max_age=0 forces re-auth)", loc)
	}
	// Login through the pending-return cookie; the fresh session is bound to
	// this demand and the redirect returns to authorize, which now detours to
	// consent (no approval) carrying the binding.
	pendingCookie := cookieFromResponse(t, rec)
	login := e.postForm("/auth/login", url.Values{"username": {"bob"}, "password": {"test-only-password"}}.Encode(), cookie(pendingCookie))
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %q", login.Code, login.Body.String())
	}
	c2 := cookieFromResponse(t, login)
	rec = e.get(location(t, login).String(), cookie(c2))
	if rec.Code != http.StatusFound {
		t.Fatalf("post-login authorize = %d %q", rec.Code, rec.Body.String())
	}
	if got := location(t, rec); got.Path != "/auth/consent" {
		t.Fatalf("post-login Location = %q, want the consent page (no approval)", got)
	}
	// Approve; the carried query must still hold _reauth so the final
	// authorize recognizes the bound login and issues a code, not a second
	// login detour.
	page := e.get(location(t, rec).String(), cookie(c2))
	if page.Code != http.StatusOK {
		t.Fatalf("consent page = %d", page.Code)
	}
	f := consentFields(t, page.Body.String())
	if !f.Has("return_query") || !strings.Contains(f.Get("return_query"), "_reauth=") {
		t.Fatalf("consent return_query = %q, want the re-auth binding preserved", f.Get("return_query"))
	}
	f.Set("decision", "approve")
	approved := e.postForm("/auth/consent", f.Encode(), cookie(c2))
	if approved.Code != http.StatusFound {
		t.Fatalf("approve = %d %q", approved.Code, approved.Body.String())
	}
	final := e.get(location(t, approved).String(), cookie(c2))
	if final.Code != http.StatusFound {
		t.Fatalf("post-approval authorize = %d %q", final.Code, final.Body.String())
	}
	if got := location(t, final); !strings.HasPrefix(got.String(), callback+"?") || got.Query().Get("code") == "" {
		t.Fatalf("post-approval Location = %q, want a code with no second login", got)
	}
}

// A re-authentication demand that expires before the login completes must be
// renewed by replacing the single _reauth value, never appending a second (the
// duplicate-rejecting parser would refuse its own continuation).
func TestAuthorizeMaxAgeRenewalNeverDuplicatesReauthParam(t *testing.T) {
	e := newMaxAuthEnv(t)
	c := e.login(t)
	e.clock.t = e.clock.t.Add(2 * time.Hour) // stale session
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"max_age": "3600", "scope": "openid"}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize = %d %q", rec.Code, rec.Body.String())
	}
	rq := location(t, rec).Query().Get("return_query")
	if rq == "" || strings.Count(rq, "_reauth=") != 1 || !strings.Contains(rq, "max_age=3600") {
		t.Fatalf("return_query = %q, want exactly one _reauth and max_age", rq)
	}

	// Let the demand go stale, then re-present the same carried query with the
	// stale cookie: the endpoint must demand re-auth again, and the renewed
	// query must still carry exactly one _reauth.
	e.clock.t = e.clock.t.Add(16 * time.Minute)
	replay := e.get("/oauth/authorize?"+rq, cookie(c))
	if replay.Code != http.StatusFound {
		t.Fatalf("replay = %d %q", replay.Code, replay.Body.String())
	}
	renewed := location(t, replay).Query().Get("return_query")
	if renewed == "" || strings.Count(renewed, "_reauth=") != 1 {
		t.Fatalf("renewed return_query = %q, want exactly one _reauth (no duplicate)", renewed)
	}
}

// A pushed request whose redirect URI was retired from the client's
// registration after the push must not receive an error redirect through the
// retired URI: the preview re-validates the registration before redirecting.
func TestAuthorizePushedMaxAgeRotatedRedirectURINotRedirected(t *testing.T) {
	e := newExtEnv(t, false)
	rec := e.postForm("/oauth/par", parBody(map[string]string{"max_age": "5", "prompt": "none"}), basic("client-a", parPass))
	if rec.Code != 201 {
		t.Fatalf("par = %d %s", rec.Code, rec.Body.String())
	}
	ru := decode(t, rec)["request_uri"].(string)

	// Rotate the callback so the pushed redirect URI is retired.
	cl, err := e.store.Clients().Get(context.Background(), "client-a")
	if err != nil {
		t.Fatal(err)
	}
	cl.RedirectURIs = []string{"https://client.example/new-callback"}
	if err := e.store.Clients().Update(context.Background(), cl); err != nil {
		t.Fatal(err)
	}

	c := e.login(t)
	e.clock.t = e.clock.t.Add(10 * time.Second) // stale for max_age=5
	q := url.Values{"client_id": {"client-a"}, "request_uri": {ru}}.Encode()
	rec = e.get("/oauth/authorize?"+q, cookie(c))
	// The request_uri is now invalid (retired redirect URI); the handler must
	// not redirect state through the retired callback. It reports the failure
	// directly instead.
	if rec.Code == http.StatusFound {
		loc := location(t, rec)
		if strings.HasPrefix(loc.String(), callback+"?") {
			t.Fatalf("redirected state to the retired callback: %q", loc)
		}
	}
	if rec.Header().Get("Location") != "" {
		t.Fatalf("must not redirect, got Location %q", rec.Header().Get("Location"))
	}
}

// A completed max_age=0 authorization must not mint a second code from the
// same re-authentication: the binding is single use. Replaying the exact
// post-login continuation URL with the same fresh session must force another
// login (max_age=0 ≡ prompt=login), never a code.
func TestAuthorizeMaxAgeZeroBindingIsSingleUse(t *testing.T) {
	e := newExtEnv(t, false) // conformance: login + token service for auth_time
	// A user with a stored approval, so the post-login authorize issues a code
	// directly (no consent detour to consume time).
	_ = e.newUser(t, "user-2", "bob", "read") // create user; we re-login anonymously below
	approveClient(t, e.store, "user-2", "client-a", "read")

	// Anonymous GET authorize (max_age=0) → login detour with a minted proof.
	rec := e.get("/oauth/authorize?" + authQuery("client-a", callback, map[string]string{"max_age": "0", "scope": "read"}))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
	}
	pendingCookie := cookieFromResponse(t, rec)

	// Login through the pending-return cookie (runner style: no return_query).
	login := e.postForm("/auth/login", url.Values{"username": {"bob"}, "password": {"test-only-password"}}.Encode(), cookie(pendingCookie))
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %q", login.Code, login.Body.String())
	}
	back := location(t, login)
	if !strings.Contains(back.String(), "_reauth=") {
		t.Fatalf("login redirect %q lost the re-auth binding", back)
	}
	sessionCookie := cookieFromResponse(t, login)

	// First presentation issues the code and spends the binding.
	first := e.get(back.String(), cookie(sessionCookie))
	if first.Code != http.StatusFound {
		t.Fatalf("carried authorize = %d %q", first.Code, first.Body.String())
	}
	got := location(t, first)
	if !strings.HasPrefix(got.String(), callback+"?") || got.Query().Get("code") == "" {
		t.Fatalf("first Location = %q, want a code", got)
	}

	// Replaying the exact same continuation URL with the same session must not
	// mint another code: the binding is spent, so max_age=0 re-authenticates.
	replay := e.get(back.String(), cookie(sessionCookie))
	if replay.Code != http.StatusFound {
		t.Fatalf("replay = %d %q", replay.Code, replay.Body.String())
	}
	if got := location(t, replay); got.Path != "/auth/login" || strings.Contains(got.String(), "code=") {
		t.Fatalf("replay Location = %q, want a login detour (binding spent), never a second code", got)
	}
}

// A pushed request with prompt=none, a fresh session and no stored approval
// must deliver consent_required to the relying party at the pushed redirect
// URI (with state and iss), not as a local JSON error — prompt=none forbids
// interactive consent and the error must reach the client callback.
func TestAuthorizePushedPromptNoneMissingApprovalConsentRequiredRedirects(t *testing.T) {
	e := newExtEnv(t, false)
	rec := e.postForm("/oauth/par", parBody(map[string]string{"prompt": "none"}), basic("client-a", parPass))
	if rec.Code != 201 {
		t.Fatalf("par = %d %s", rec.Code, rec.Body.String())
	}
	ru := decode(t, rec)["request_uri"].(string)

	// A fresh session with no stored approval for client-a.
	c := e.newUser(t, "user-2", "bob", "read")

	q := url.Values{"client_id": {"client-a"}, "request_uri": {ru}}.Encode()
	rec = e.get("/oauth/authorize?"+q, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize = %d %s", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") ||
		loc.Query().Get("error") != "consent_required" ||
		loc.Query().Get("state") != "s-par" ||
		loc.Query().Get("iss") == "" {
		t.Fatalf("Location = %q, want callback with error=consent_required, state and iss", loc)
	}
}
