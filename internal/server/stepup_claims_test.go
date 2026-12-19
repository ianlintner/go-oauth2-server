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
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

const (
	acrBasic  = "urn:example:acr:basic"
	acrSilver = "urn:mace:incommon:iap:silver"
)

// stepupEnv is a self-contained conformance harness with a token service and a user whose acr_levels are persisted.
type stepupEnv struct {
	h      http.Handler
	store  oauth.Store
	clock  *hClock
	sess   *session.Manager
	tokens *token.Service
}

func (e *stepupEnv) do(t *testing.T, method, target string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	for _, o := range opts {
		o(r)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func (e *stepupEnv) post(t *testing.T, target, clientID, form string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if clientID != "" {
		r.Header.Set("Authorization", "Basic "+basicAuth(clientID))
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}
func newStepupEnv(t *testing.T, conformance bool) *stepupEnv {
	t.Helper()
	st, err := sqlite.Open(sqlite.MemoryDSN)
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	rnd := oauth.CryptoRandom{}
	ctx := context.Background()
	hash := func(s string) string {
		h, e := secret.Hash(rnd, s)
		must(t, e)
		return h
	}
	for _, c := range []oauth.Client{
		{ID: "client-a", SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic", RedirectURIs: []string{callback}, Scopes: []string{"openid"}, GrantTypes: []string{"authorization_code", "refresh_token"}},
		{ID: "client-cc", SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic", Scopes: []string{"read"}, GrantTypes: []string{"client_credentials"}},
	} {
		must(t, st.Clients().Create(ctx, c))
	}
	alice := oauth.User{ID: "user-1", Username: "alice", PasswordHash: hash("test-only-password"), Scopes: []string{"openid"}, ACRLevels: []string{acrBasic, acrSilver}}
	must(t, st.Users().Create(ctx, alice))
	approveClient(t, st, "user-1", "client-a", "openid")
	clk := &hClock{t: time.Unix(1_700_000_000, 0).UTC()}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	ks, err := jwt.NewKeySet(key)
	must(t, err)
	tokens, err := token.New(token.Config{
		Issuer: issuer, Store: st, Clock: clk, Random: rnd, Keys: ks,
		Signer: jwt.NewSigner(ks, jwt.WithType(token.AccessTokenType)), Verifier: jwt.NewVerifier(ks, jwt.WithRequiredType(token.AccessTokenType)),
		IDSigner: jwt.NewSigner(ks), IDVerifier: jwt.NewVerifier(ks),
		IntrospectionSigner: jwt.NewSigner(ks, jwt.WithType(token.IntrospectionTokenType)),
	})
	must(t, err)
	svc, err := authcode.New(authcode.Config{Store: st, Clock: clk, Random: rnd, Tokens: tokens, Issuer: issuer, TokenEndpoint: issuer + "/oauth/token"})
	must(t, err)
	sess, err := session.New([]byte("0123456789abcdef0123456789abcdef"), clk, true, st.Sessions())
	must(t, err)
	deps := server.Deps{Service: svc, Sessions: sess, Issuer: issuer, Conformance: conformance, Tokens: tokens, ACRValuesSupported: []string{acrBasic, acrSilver}}
	return &stepupEnv{h: server.New(deps), store: st, clock: clk, sess: sess, tokens: tokens}
}
func (e *stepupEnv) login(t *testing.T, acr string) *httptest.ResponseRecorder {
	t.Helper()
	body := "username=alice&password=test-only-password"
	if acr != "" {
		body += "&acr=" + url.QueryEscape(acr)
	}
	return e.post(t, "/auth/login", "", body)
}
func (e *stepupEnv) loginCookie(t *testing.T, acr string) reqOpt {
	t.Helper()
	rec := e.login(t, acr)
	if rec.Code >= 400 {
		t.Fatalf("login = %d %q", rec.Code, rec.Body.String())
	}
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("login set %d cookies", len(cs))
	}
	return cookie(cs[0].Name + "=" + cs[0].Value)
}
func (e *stepupEnv) mint(t *testing.T) (access, id, refresh string) {
	t.Helper()
	rec := e.do(t, http.MethodGet, "/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"scope": "openid"}), e.loginCookie(t, acrSilver))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize = %d %q", rec.Code, rec.Body.String())
	}
	code := location(t, rec).Query().Get("code")
	if code == "" {
		t.Fatal("no code issued")
	}
	trr := e.post(t, "/oauth/token", "client-a", codeForm(code))
	if trr.Code != http.StatusOK {
		t.Fatalf("token = %d %q", trr.Code, trr.Body.String())
	}
	var body map[string]any
	must(t, json.Unmarshal(trr.Body.Bytes(), &body))
	return body["access_token"].(string), body["id_token"].(string), body["refresh_token"].(string)
}
func (e *stepupEnv) introspect(t *testing.T, clientID, token string, jwtResp bool) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader("token="+url.QueryEscape(token)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Basic "+basicAuth(clientID))
	if jwtResp {
		r.Header.Set("Accept", "application/token-introspection+jwt")
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}
func basicAuth(clientID string) string {
	return base64.StdEncoding.EncodeToString([]byte(clientID + ":test-only-secret"))
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func TestStepUpDiscoveryPublishesACRValuesSupportedAndAcrClaim(t *testing.T) {
	e := newStepupEnv(t, true)
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		body := jsonBody(t, e.do(t, http.MethodGet, path))
		got, _ := body["acr_values_supported"].([]any)
		if len(got) != 2 || got[0] != acrBasic || got[1] != acrSilver {
			t.Fatalf("%s acr_values_supported = %v", path, body["acr_values_supported"])
		}
	}
	claims := jsonBody(t, e.do(t, http.MethodGet, "/.well-known/openid-configuration"))["claims_supported"].([]any)
	for _, c := range claims {
		if c == "acr" {
			return
		}
	}
	t.Fatalf("claims_supported missing \"acr\": %v", claims)
}
func TestStepUpLoginFormAcceptsListedACRAndRejectsUnlisted(t *testing.T) {
	e := newStepupEnv(t, true)
	rec := e.login(t, acrSilver)
	if rec.Code >= 400 {
		t.Fatalf("login with listed acr = %d %q", rec.Code, rec.Body.String())
	}
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("login set %d cookies", len(cs))
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(cs[0])
	if info, ok := e.sess.Lookup(r); !ok || info.ACR != acrSilver {
		t.Fatalf("session acr = %q (ok=%v), want %q", info.ACR, ok, acrSilver)
	}
	rec = e.login(t, "urn:example:acr:gold")
	if rec.Code != http.StatusFound {
		t.Fatalf("unlisted acr login = %d, want 302", rec.Code)
	}
	loc := location(t, rec)
	if loc.Path != "/auth/login" || loc.Query().Get("error") == "" {
		t.Fatalf("refusal redirect = %q, want /auth/login with error=", loc.String())
	}
}
func TestStepUpProductionFormCannotSelectACR(t *testing.T) {
	e := newStepupEnv(t, false)
	if rec := e.do(t, http.MethodPost, "/auth/login"); rec.Code == http.StatusOK || rec.Code == http.StatusFound {
		t.Fatalf("production login = %d, want disabled", rec.Code)
	}
}
func TestStepUpAuthorizeEnforcesACRValues(t *testing.T) {
	e := newStepupEnv(t, true)
	rec := e.do(t, http.MethodGet, "/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"acr_values": acrSilver}), e.loginCookie(t, acrSilver))
	if rec.Code != http.StatusFound || location(t, rec).Query().Get("code") == "" {
		t.Fatalf("satisfied authorize = %d %q", rec.Code, rec.Body.String())
	}
	rec = e.do(t, http.MethodGet, "/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"acr_values": acrSilver}), e.loginCookie(t, acrBasic))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Query().Get("error") != "unmet_authentication_requirements" {
		t.Fatalf("unsatisfied authorize = %d %q", rec.Code, loc.String())
	}
	if loc.Query().Get("state") != "s1" || loc.Query().Get("iss") != issuer {
		t.Fatalf("refusal missing state/iss: %q", loc.String())
	}
}
func TestStepUpTokensCarryACRAndAuthTime(t *testing.T) {
	e := newStepupEnv(t, true)
	ctx := context.Background()
	at, idt, _ := e.mint(t)
	authTime := e.clock.t.Unix()
	vt, err := e.tokens.VerifyAccessToken(ctx, at)
	if err != nil || vt.ACR != acrSilver || !vt.AuthTime.Equal(e.clock.t) {
		t.Fatalf("access token acr=%q auth_time=%v err=%v, want %q @ %v", vt.ACR, vt.AuthTime, err, acrSilver, e.clock.t)
	}
	claims, err := e.tokens.VerifyIDTokenHint(ctx, idt)
	must(t, err)
	if claims["acr"] != acrSilver || int64(claims["auth_time"].(float64)) != authTime {
		t.Fatalf("id token claims = %v, want acr=%q auth_time=%d", claims, acrSilver, authTime)
	}
	intro := jsonBody(t, e.introspect(t, "client-a", at, false))
	if intro["acr"] != acrSilver || int64(intro["auth_time"].(float64)) != authTime {
		t.Fatalf("introspect acr=%v auth_time=%v, want %q %d", intro["acr"], intro["auth_time"], acrSilver, authTime)
	}
	// RFC 9701 signed JWS introspection carries the same claims.
	rec := e.introspect(t, "client-a", at, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("signed introspect = %d %q", rec.Code, rec.Body.String())
	}
	var set jose.JSONWebKeySet
	must(t, json.Unmarshal(e.do(t, http.MethodGet, "/.well-known/jwks.json").Body.Bytes(), &set))
	inner, _ := verifyIntrospectionJWS(t, rec.Body.String(), set)["token_introspection"].(map[string]any)
	if inner == nil {
		t.Fatalf("signed introspect missing token_introspection body")
	}
	if inner["acr"] != acrSilver || int64(inner["auth_time"].(float64)) != authTime {
		t.Fatalf("signed introspect acr=%v auth_time=%v", inner["acr"], inner["auth_time"])
	}
}
func TestStepUpClientCredentialsTokensCarryNeitherACRNorAuthTime(t *testing.T) {
	e := newStepupEnv(t, true)
	rec := e.post(t, "/oauth/token", "client-cc", "grant_type=client_credentials&scope=read")
	var body map[string]any
	must(t, json.Unmarshal(rec.Body.Bytes(), &body))
	at := body["access_token"].(string)
	vt, err := e.tokens.VerifyAccessToken(context.Background(), at)
	must(t, err)
	if vt.ACR != "" || !vt.AuthTime.IsZero() {
		t.Fatalf("client_credentials acr=%q auth_time=%v, want neither", vt.ACR, vt.AuthTime)
	}
	intro := jsonBody(t, e.introspect(t, "client-cc", at, false))
	if _, present := intro["acr"]; present {
		t.Fatalf("client_credentials introspection leaked acr: %v", intro)
	}
	if _, present := intro["auth_time"]; present {
		t.Fatalf("client_credentials introspection leaked auth_time: %v", intro)
	}
}
func TestStepUpReauthLeavesOldTokenAuthTimeUnchanged(t *testing.T) {
	e := newStepupEnv(t, true)
	ctx := context.Background()
	firstAuth := e.clock.t
	at1, _, _ := e.mint(t)
	vt1, err := e.tokens.VerifyAccessToken(ctx, at1)
	if err != nil || !vt1.AuthTime.Equal(firstAuth) {
		t.Fatalf("first token auth_time = %v err=%v, want %v", vt1.AuthTime, err, firstAuth)
	}
	e.clock.t = firstAuth.Add(time.Minute)
	at2, _, _ := e.mint(t)
	vt2, err := e.tokens.VerifyAccessToken(ctx, at2)
	if err != nil || !vt2.AuthTime.Equal(e.clock.t) || vt2.AuthTime.Equal(vt1.AuthTime) {
		t.Fatalf("new token auth_time = %v err=%v, want %v", vt2.AuthTime, err, e.clock.t)
	}
	vt1again, err := e.tokens.VerifyAccessToken(ctx, at1)
	if err != nil || !vt1again.AuthTime.Equal(firstAuth) {
		t.Fatalf("old token auth_time changed to %v err=%v", vt1again.AuthTime, err)
	}
	in, err := e.tokens.Introspect(ctx, at1)
	if err != nil || !in.AuthTime.Equal(firstAuth) {
		t.Fatalf("old token introspection auth_time = %v err=%v", in.AuthTime, err)
	}
}
func TestStepUpRefreshRetainsACRAndAuthTime(t *testing.T) {
	e := newStepupEnv(t, true)
	ctx := context.Background()
	firstAuth := e.clock.t
	_, _, rt := e.mint(t)
	// Advance the clock: the rotated access token must keep the ORIGINAL
	// auth_time (pinned at session issuance), never the refresh time.
	e.clock.t = firstAuth.Add(time.Hour)
	trr := e.post(t, "/oauth/token", "client-a", "grant_type=refresh_token&refresh_token="+url.QueryEscape(rt))
	if trr.Code != http.StatusOK {
		t.Fatalf("refresh = %d %q", trr.Code, trr.Body.String())
	}
	var body map[string]any
	must(t, json.Unmarshal(trr.Body.Bytes(), &body))
	at := body["access_token"].(string)
	vt, err := e.tokens.VerifyAccessToken(ctx, at)
	if err != nil || vt.ACR != acrSilver || !vt.AuthTime.Equal(firstAuth) {
		t.Fatalf("refreshed token acr=%q auth_time=%v err=%v, want %q @ %v", vt.ACR, vt.AuthTime, err, acrSilver, firstAuth)
	}
	if vt.AuthTime.Equal(e.clock.t) {
		t.Fatalf("refreshed token auth_time=%v equals refresh time, want original %v", vt.AuthTime, firstAuth)
	}
}
