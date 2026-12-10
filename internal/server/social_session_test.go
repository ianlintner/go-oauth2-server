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
	"github.com/ianlintner/go-oauth2-server/internal/social"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// A session established by a social callback must work on an authenticated
// OAuth route: currentUser compares the cookie's credential tag against the
// provisioned user's stored hash. The fake provider uses "social@example.com"
// and sub "google-user-1", so the mapped username is google:google-user-1.
func TestSocialSessionWorksOnAuthorize(t *testing.T) {
	ctx := context.Background()
	_, ep := fakeProvider(t)
	reg := social.NewRegistry(func(k string) string {
		switch k {
		case "OAUTH2_GOOGLE_CLIENT_ID":
			return "conformance-dummy-client"
		case "OAUTH2_GOOGLE_CLIENT_SECRET":
			return "conformance-dummy-secret"
		}
		return ""
	})
	reg.SetEndpoints("google", *ep)
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clk := &hClock{t: time.Unix(1_700_000_000, 0).UTC()}
	rnd := oauth.CryptoRandom{}
	hash := func(s string) string {
		h, e := secret.Hash(rnd, s)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	if err := st.Clients().Create(ctx, oauth.Client{
		ID: "client-a", SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic",
		RedirectURIs: []string{callback}, Scopes: []string{"openid"}, GrantTypes: []string{"authorization_code"},
	}); err != nil {
		t.Fatal(err)
	}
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
	sess, err := session.New([]byte("0123456789abcdef0123456789abcdef"), clk, false, st.Sessions())
	if err != nil {
		t.Fatal(err)
	}
	h := server.New(server.Deps{
		Service: svc, Sessions: sess, Issuer: issuer, Social: reg,
		SocialStateKey:   []byte("0123456789abcdef0123456789abcdef"),
		SocialHTTPClient: social.NewHTTPClient(time.Second), Users: st.Users(), Tokens: tokens,
	})
	get := func(path, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	login := get("/auth/login/google", "")
	loc, err := url.Parse(login.Header().Get("Location"))
	if err != nil || loc.Query().Get("state") == "" {
		t.Fatalf("login = %d %q: %v", login.Code, login.Header().Get("Location"), err)
	}
	cs := login.Result().Cookies()
	if len(cs) == 0 {
		t.Fatal("login set no cookie")
	}
	stateCookie := cs[0].Name + "=" + cs[0].Value
	cb := get("/auth/callback/google?code=valid-code&state="+url.QueryEscape(loc.Query().Get("state")), stateCookie)
	if cb.Code != http.StatusFound {
		t.Fatalf("callback = %d %q", cb.Code, cb.Body.String())
	}
	var sessionCookie string
	for _, c := range cb.Result().Cookies() {
		if strings.Contains(c.Name, "oauth2_session") {
			sessionCookie = c.Name + "=" + c.Value
		}
	}
	if sessionCookie == "" {
		t.Fatal("callback set no session cookie")
	}
	// A stored approval lets prompt=none issue a code without the consent UI.
	socialUser, err := st.Users().GetByUsername(ctx, "google:google-user-1")
	if err != nil {
		t.Fatal(err)
	}
	approveClient(t, st, socialUser.ID, "client-a", "openid")
	// prompt=none with a live session issues a code; without one it would
	// redirect with error=login_required.
	auth := get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{
		"scope": "openid", "prompt": "none",
	}), sessionCookie)
	got, err := url.Parse(auth.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Query().Get("error") == "login_required" || got.Query().Get("code") == "" {
		t.Fatalf("social session rejected on authorize: %d %q (body %s)", auth.Code, auth.Header().Get("Location"), auth.Body.String())
	}
}
