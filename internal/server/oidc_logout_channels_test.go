package server_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

const logoutTokenEvent = "http://schemas.openid.net/event/backchannel-logout"

type channelClient struct {
	id                   string
	frontURI             string
	frontSessionRequired bool
	backURI              string
	backSessionRequired  bool
	postLogout           []string
	loggedIn             bool
}

type loggedPost struct {
	contentType string
	form        url.Values
}

type receiver struct {
	mu     sync.Mutex
	posts  []loggedPost
	status int
	delay  time.Duration
}

func (r *receiver) serve(w http.ResponseWriter, req *http.Request) {
	body := make([]byte, 1<<16)
	n, _ := req.Body.Read(body)
	form, _ := url.ParseQuery(string(body[:n]))
	r.mu.Lock()
	r.posts = append(r.posts, loggedPost{contentType: req.Header.Get("Content-Type"), form: form})
	status, delay := r.status, r.delay
	r.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
}

func (r *receiver) received() []loggedPost {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]loggedPost(nil), r.posts...)
}

type channelEnv struct {
	h          http.Handler
	store      oauth.Store
	tokens     *token.Service
	keys       *jwt.KeySet
	clock      *hClock
	deps       server.Deps
	sess       *session.Manager
	clientByID map[string]channelClient
}

// newChannelEnv builds a production-shaped stack whose per-session client set
// contains exactly the clients marked loggedIn (issued a code in that session).
func newChannelEnv(t *testing.T, clients []channelClient) *channelEnv {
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
	byID := make(map[string]channelClient, len(clients))
	if err := st.Users().Create(ctx, oauth.User{ID: "user-1", Username: "alice", PasswordHash: hash("test-only-password"), Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range clients {
		byID[c.id] = c
		rec := oauth.Client{ID: c.id, SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic",
			RedirectURIs: []string{callback}, PostLogoutRedirectURIs: c.postLogout,
			FrontchannelLogoutURI: c.frontURI, FrontchannelLogoutSessionRequired: c.frontSessionRequired,
			BackchannelLogoutURI: c.backURI, BackchannelLogoutSessionRequired: c.backSessionRequired,
			Scopes: []string{"openid"}, GrantTypes: []string{"authorization_code"}}
		if err := st.Clients().Create(ctx, rec); err != nil {
			t.Fatal(err)
		}
		approveClient(t, st, "user-1", c.id, "openid")
	}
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
		Signer:       jwt.NewSigner(ks, jwt.WithType(token.AccessTokenType)),
		Verifier:     jwt.NewVerifier(ks, jwt.WithRequiredType(token.AccessTokenType)),
		IDSigner:     jwt.NewSigner(ks),
		IDVerifier:   jwt.NewVerifier(ks),
		LogoutSigner: jwt.NewSigner(ks, jwt.WithType(token.LogoutTokenType)),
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
	deps := server.Deps{Service: svc, Sessions: sess, Issuer: issuer, Conformance: true,
		Tokens: tokens, Clients: st.Clients(),
		LogoutHTTPClient: &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	e := &channelEnv{store: st, tokens: tokens, keys: ks, clock: clk, deps: deps, sess: sess, clientByID: byID}
	// Wrap the handler so tests can swap in receivers after construction.
	e.h = server.New(deps)
	return e
}

// useDefaultLogoutClient rebuilds the handler without a test HTTP client so
// the production public-only dialer is exercised.
func (e *channelEnv) useDefaultLogoutClient() {
	d := e.deps
	d.LogoutHTTPClient = nil
	e.h = server.New(d)
}

// loginAndIssueTokens performs a browser login and redeems a code for each
// client marked loggedIn, so the session's client set is populated for real.
func (e *channelEnv) loginAndIssueTokens(t *testing.T) string {
	t.Helper()
	h := httptest.NewServer(e.h)
	t.Cleanup(h.Close)
	jar := &cookieJar{}
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	login, err := client.PostForm(h.URL+"/auth/login", url.Values{"username": {"alice"}, "password": {"test-only-password"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = login.Body.Close()
	if login.StatusCode >= 400 {
		t.Fatalf("login = %d", login.StatusCode)
	}
	for _, c := range e.clientByID {
		if !c.loggedIn {
			continue
		}
		target := h.URL + "/oauth/authorize?" + authQuery(c.id, callback, map[string]string{"scope": "openid"})
		authz, err := client.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		_ = authz.Body.Close()
		code := authz.Header.Get("Location")
		u, err := url.Parse(code)
		if err != nil || u.Query().Get("code") == "" {
			t.Fatalf("authorize location = %q (%v)", code, err)
		}
		req, _ := http.NewRequest(http.MethodPost, h.URL+"/oauth/token", strings.NewReader(codeForm(u.Query().Get("code"))))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(c.id, "test-only-secret")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token for %s = %d", c.id, resp.StatusCode)
		}
	}
	cookie := ""
	for _, c := range jar.cookies {
		cookie = c.Name + "=" + c.Value
	}
	if cookie == "" {
		t.Fatal("no session cookie")
	}
	return cookie
}

type cookieJar struct{ cookies []*http.Cookie }

func (j *cookieJar) SetCookies(_ *url.URL, cs []*http.Cookie) { j.cookies = append(j.cookies, cs...) }
func (j *cookieJar) Cookies(_ *url.URL) []*http.Cookie        { return j.cookies }

// idToken signs an id_token_hint matching the logged-in user, using the
// environment's own RS256 ID-token signer.
func (e *channelEnv) idToken(t *testing.T) string {
	t.Helper()
	idt, err := e.tokens.IssueIDToken(context.Background(), token.IDTokenParams{ClientID: "client-logout", Subject: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	return idt
}

// get performs an unauthenticated GET (for discovery documents).
func (e *channelEnv) get(target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

// getWithCookie performs a GET with the browser's logout session cookie.
func (e *channelEnv) getWithCookie(target, c string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	name, value, _ := strings.Cut(c, "=")
	r.AddCookie(&http.Cookie{Name: name, Value: value})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

// verifyLogoutToken checks the signature against the published JWKS and the
// required back-channel claims.
func verifyLogoutToken(t *testing.T, e *channelEnv, raw string) map[string]any {
	t.Helper()
	jwksRaw, err := e.tokens.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(jwksRaw, &set); err != nil {
		t.Fatal(err)
	}
	obj, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("parse logout token: %v", err)
	}
	payload, err := obj.Verify(set.Keys[0])
	if err != nil {
		t.Fatalf("logout token signature: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func assertClaim(t *testing.T, claims map[string]any, key string, want any) {
	t.Helper()
	if got := claims[key]; got != want {
		t.Fatalf("claim %q = %v, want %v", key, got, want)
	}
}

// The token is a JWT signed with the published ID-token key: typ logout+jwt,
// short expiry, events, always sub, sid only when the client requires it, and
// never a nonce.
func TestBackchannelLogoutTokenClaimsAndSignature(t *testing.T) {
	r := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	defer srv.Close()
	back := srv.URL + "/back"
	front := "https://rp.example/fc"
	e := newChannelEnv(t, []channelClient{
		{id: "client-logout", loggedIn: true, backURI: back, backSessionRequired: true, frontURI: front, frontSessionRequired: true, postLogout: []string{logoutRedirect}},
		{id: "idle-client", backURI: "https://idle.example/back", frontURI: "https://idle.example/front"},
	})
	c := e.loginAndIssueTokens(t)
	rec := e.getWithCookie(logoutGet(e.idToken(t), "", "", ""), c)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d %q", rec.Code, rec.Body.String())
	}
	posts := r.received()
	if len(posts) != 1 {
		t.Fatalf("backchannel posts = %d, want 1 (only logged-in client)", len(posts))
	}
	if posts[0].contentType != "application/x-www-form-urlencoded" {
		t.Fatalf("content type = %q", posts[0].contentType)
	}
	raw := posts[0].form.Get("logout_token")
	if raw == "" {
		t.Fatal("no logout_token")
	}
	claims := verifyLogoutToken(t, e, raw)
	assertClaim(t, claims, "iss", issuer)
	assertClaim(t, claims, "aud", "client-logout")
	assertClaim(t, claims, "sub", "user-1")
	if _, ok := claims["nonce"]; ok {
		t.Fatal("logout token must not contain nonce")
	}
	if _, ok := claims["events"].(map[string]any)[logoutTokenEvent]; !ok {
		t.Fatalf("events = %v", claims["events"])
	}
	jti, _ := claims["jti"].(string)
	if len(jti) < 16 {
		t.Fatalf("jti = %q", jti)
	}
	iat, iatOK := claims["iat"].(float64)
	exp, expOK := claims["exp"].(float64)
	if !iatOK || !expOK || exp-iat != 120 {
		t.Fatalf("iat/exp = %v/%v, want 120s window", claims["iat"], claims["exp"])
	}
	// The token header must carry typ=logout+jwt and the published kid.
	parts := strings.Split(raw, ".")
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var hdr map[string]any
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		t.Fatal(err)
	}
	assertClaim(t, hdr, "typ", token.LogoutTokenType)
	assertClaim(t, hdr, "kid", e.keys.KeyID())
	// Front channel must not include the idle client's iframe.
	body := rec.Body.String()
	if strings.Contains(body, "idle.example") {
		t.Fatalf("idle client notified in iframe page: %s", body)
	}
	if !strings.Contains(body, front) || !strings.Contains(body, "sid=") {
		t.Fatalf("missing frontchannel iframe/sid: %s", body)
	}
}

func TestBackchannelLogoutTokenOmitsSIDWhenNotRequired(t *testing.T) {
	r := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	defer srv.Close()
	e := newChannelEnv(t, []channelClient{{id: "client-logout", loggedIn: true, backURI: srv.URL + "/back"}})
	c := e.loginAndIssueTokens(t)
	rec := e.getWithCookie(logoutGet(e.idToken(t), "", "", ""), c)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d", rec.Code)
	}
	posts := r.received()
	if len(posts) != 1 {
		t.Fatalf("posts = %d", len(posts))
	}
	claims := verifyLogoutToken(t, e, posts[0].form.Get("logout_token"))
	if _, ok := claims["sid"]; ok {
		t.Fatalf("sid present when not required: %v", claims["sid"])
	}
}

func TestBackchannelReceiverFailureDoesNotBreakLogout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		delay  time.Duration
	}{
		{"500", http.StatusInternalServerError, 0},
		{"timeout", http.StatusOK, 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &receiver{status: tc.status, delay: tc.delay}
			srv := httptest.NewServer(http.HandlerFunc(r.serve))
			defer srv.Close()
			e := newChannelEnv(t, []channelClient{{id: "client-logout", loggedIn: true, backURI: srv.URL + "/back", postLogout: []string{logoutRedirect}}})
			c := e.loginAndIssueTokens(t)
			start := time.Now()
			rec := e.getWithCookie(logoutGet(e.idToken(t), "", logoutRedirect, ""), c)
			if rec.Code != http.StatusFound {
				t.Fatalf("logout = %d %q, want redirect", rec.Code, rec.Body.String())
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("logout blocked for %v", elapsed)
			}
			if got := rec.Header().Get("Location"); got != logoutRedirect {
				t.Fatalf("Location = %q", got)
			}
		})
	}
}

func TestFrontchannelIframeEscapingAndPostLogoutRedirect(t *testing.T) {
	evil := "https://rp.example/fc?x=\"><script>alert(1)</script>&y=<b>"
	r := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	defer srv.Close()
	evilRedirect := "https://client.example/done?x=<b>&y=\"q\""
	e := newChannelEnv(t, []channelClient{{id: "client-logout", loggedIn: true,
		frontURI: evil, frontSessionRequired: true, backURI: srv.URL + "/back",
		postLogout: []string{evilRedirect}}})
	c := e.loginAndIssueTokens(t)
	rec := e.getWithCookie(logoutGet(e.idToken(t), "", evilRedirect, ""), c)
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatalf("unescaped frontchannel URI in %s", body)
	}
	if !strings.Contains(body, "%3Cscript%3E") || !strings.Contains(body, "&amp;") {
		t.Fatalf("URI not escaped in: %s", body)
	}
	lower := strings.ToLower(body)
	if !strings.Contains(lower, `\u003c`) {
		t.Fatalf("redirect not JS-escaped: %s", body)
	}
	if !strings.Contains(body, "iframe") {
		t.Fatalf("no iframe: %s", body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-src") {
		t.Fatalf("CSP missing frame-src: %q", csp)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("nosniff missing")
	}
}

func TestFrontchannelRedirectCannotBreakScriptContext(t *testing.T) {
	// The redirect is registered, but a quote/angle-bracket-bearing registered
	// URI must still be rendered as a JS string, never as executable markup.
	evilRedirect := `https://client.example/done?x=</script><script>alert(1)</script>&y="q"`
	e := newChannelEnv(t, []channelClient{{id: "client-logout", loggedIn: true,
		frontURI: "https://rp.example/fc", frontSessionRequired: true,
		postLogout: []string{evilRedirect}}})
	c := e.loginAndIssueTokens(t)
	rec := e.getWithCookie(logoutGet(e.idToken(t), "", evilRedirect, ""), c)
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") || strings.Contains(body, `</script><script>`) {
		t.Fatalf("redirect broke out of the script context: %s", body)
	}
	if !strings.Contains(strings.ToLower(body), `\u003c/script\u003e`) {
		t.Fatalf("redirect not escaped as a JS string: %s", body)
	}
	if strings.Count(body, "<script>") != 1 {
		t.Fatalf("unexpected script elements in %s", body)
	}
}

func TestLogoutChannelDiscoveryFlags(t *testing.T) {
	on := newChannelEnv(t, nil)
	doc := jsonBody(t, on.get("/.well-known/openid-configuration"))
	for _, k := range []string{"frontchannel_logout_supported", "frontchannel_logout_session_supported",
		"backchannel_logout_supported", "backchannel_logout_session_supported"} {
		if doc[k] != true {
			t.Fatalf("%s = %v, want true", k, doc[k])
		}
	}
	rfc := jsonBody(t, on.get("/.well-known/oauth-authorization-server"))
	for _, k := range []string{"frontchannel_logout_supported", "backchannel_logout_supported"} {
		if _, ok := rfc[k]; ok {
			t.Fatalf("RFC 8414 document must not carry %s", k)
		}
	}
	offEnv := newLogoutEnv(t, false)
	off := jsonBody(t, offEnv.get("/.well-known/openid-configuration"))
	for _, k := range []string{"frontchannel_logout_supported", "backchannel_logout_supported"} {
		if _, ok := off[k]; ok {
			t.Fatalf("logout flag %s advertised while endpoint unmounted", k)
		}
	}
}
