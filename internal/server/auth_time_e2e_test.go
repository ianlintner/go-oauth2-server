package server_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

// The id_token minted from a code issued under a browser session carries
// auth_time equal to the login time (and ≤ iat); a sessionless code omits it.
func TestAuthTimeFlowsIntoIDToken(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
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
	h := server.New(server.Deps{Service: svc, Sessions: sess, Issuer: issuer, Conformance: true, Tokens: tokens})

	env := &handlerEnv{h: h, store: st, clock: clk}
	cookiePair := env.login(t)
	cookieName, cookieValue, _ := strings.Cut(cookiePair, "=")

	r := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"scope": "openid"}), nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: cookieValue})
	info, ok := sess.Lookup(r)
	if !ok {
		t.Fatal("no live session after login")
	}
	if !info.AuthTime.Equal(clk.t) {
		t.Fatalf("session AuthTime = %v, want login clock %v", info.AuthTime, clk.t)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize = %d %q", rec.Code, rec.Body.String())
	}
	code := location(t, rec).Query().Get("code")
	if code == "" {
		t.Fatal("no code issued")
	}
	sum := sha256.Sum256([]byte(code))
	codeRec, err := st.AuthCodes().GetByHash(ctx, hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if !codeRec.AuthTime.Equal(clk.t) {
		t.Fatalf("code AuthTime = %v, want login clock %v", codeRec.AuthTime, clk.t)
	}

	tr := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(codeForm(code)))
	tr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tr.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("client-a:test-only-secret")))
	trr := httptest.NewRecorder()
	h.ServeHTTP(trr, tr)
	if trr.Code != http.StatusOK {
		t.Fatalf("token = %d %q", trr.Code, trr.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(trr.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	idt, _ := body["id_token"].(string)
	if idt == "" {
		t.Fatalf("no id_token in %v", body)
	}
	claims, err := tokens.VerifyIDTokenHint(ctx, idt)
	if err != nil {
		t.Fatal(err)
	}
	authTime, ok := claims["auth_time"].(float64)
	if !ok {
		t.Fatalf("auth_time claim missing from %v", claims)
	}
	if int64(authTime) != clk.t.Unix() {
		t.Fatalf("auth_time = %v, want %d", authTime, clk.t.Unix())
	}
	iat, _ := claims["iat"].(float64)
	if iat == 0 || authTime > iat {
		t.Fatalf("auth_time=%v must be <= iat=%v", authTime, iat)
	}
}
