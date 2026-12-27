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
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// HTTP-level coverage for RFC 9101 (JAR, by value and pushed through RFC
// 9126 PAR) and RFC 9396 (authorization_details) at /oauth/authorize,
// /oauth/par, /oauth/token, /oauth/introspect and discovery metadata.

const (
	jarHTTPClient = "client-jar"
	jarHTTPKID    = "jar-http-key"
	rarHTTPType   = "payment_initiation"
	rarHTTPPay    = `[{"actions":["initiate"],"locations":["https://bank.example/pay"],"type":"payment_initiation"}]`
)

type jarHTTPEnv struct {
	*tokenEnv
	key *rsa.PrivateKey
	jti int
}

// newJARHTTPEnv builds a server whose authorization service supports an
// extra RFC 9396 type and, optionally, requires signed request objects. It
// registers client-jar: a confidential private_key_jwt client whose JWKS
// verifies both its request objects and its client assertions (RFC 7662
// introspection is client-bound, so it also introspects its own tokens).
func newJARHTTPEnv(t *testing.T, requireSigned bool) *jarHTTPEnv {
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
	objKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &objKey.PublicKey, KeyID: jarHTTPKID, Algorithm: string(jose.RS256), Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []oauth.Client{
		{ID: jarHTTPClient, AuthMethod: "private_key_jwt", RedirectURIs: []string{callback},
			Scopes: []string{"read", "write"}, GrantTypes: []string{"authorization_code", "refresh_token"}, JWKS: string(jwks)},
		{ID: "client-public", Public: true, AuthMethod: "none", RedirectURIs: []string{callback}, GrantTypes: []string{"authorization_code"}},
	} {
		if err := st.Clients().Create(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Users().Create(ctx, oauth.User{ID: "user-1", Username: "alice", PasswordHash: hash("test-only-password")}); err != nil {
		t.Fatal(err)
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
		Issuer:   issuer,
		Signer:   jwt.NewSigner(ks, jwt.WithType(token.AccessTokenType)),
		Verifier: jwt.NewVerifier(ks, jwt.WithRequiredType(token.AccessTokenType)),
		Keys:     ks, Store: st, Clock: clk, Random: rnd,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authcode.New(authcode.Config{
		Store: st, Clock: clk, Random: rnd, Tokens: tokens,
		Issuer: issuer, TokenEndpoint: issuer + "/oauth/token", JWKSCache: jwtassert.NewCache(nil, false),
		AuthorizationDetailsTypes:  []string{rarHTTPType},
		RequireSignedRequestObject: requireSigned,
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := session.New([]byte("0123456789abcdef0123456789abcdef"), clk, true, st.Sessions())
	if err != nil {
		t.Fatal(err)
	}
	deps := server.Deps{Service: svc, Sessions: sess, Issuer: issuer, Conformance: true, Tokens: tokens}
	he := &handlerEnv{h: server.New(deps), store: st, clock: clk, deps: deps, sess: sess}
	return &jarHTTPEnv{tokenEnv: &tokenEnv{handlerEnv: he, tokens: tokens, svc: svc}, key: objKey}
}

func (e *jarHTTPEnv) claims() map[string]any {
	now := e.clock.Now()
	return map[string]any{
		"iss": jarHTTPClient, "aud": issuer, "client_id": jarHTTPClient,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"response_type": "code", "redirect_uri": callback, "scope": "read",
		"state": "jar-state", "code_challenge": challenge, "code_challenge_method": "S256",
	}
}

func (e *jarHTTPEnv) sign(t *testing.T, alg jose.SignatureAlgorithm, key any, claims map[string]any) string {
	t.Helper()
	return e.signTyp(t, alg, key, "oauth-authz-req+jwt", claims)
}

func (e *jarHTTPEnv) signTyp(t *testing.T, alg jose.SignatureAlgorithm, key any, typ string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: jarHTTPKID, Algorithm: string(alg)}},
		(&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *jarHTTPEnv) signed(t *testing.T, mod func(map[string]any)) string {
	t.Helper()
	c := e.claims()
	if mod != nil {
		mod(c)
	}
	return e.sign(t, jose.RS256, e.key, c)
}

// post sends a token, PAR or introspection form authenticated as client-jar with
// a fresh private_key_jwt assertion (RFC 7523 §2.2).
func (e *jarHTTPEnv) post(t *testing.T, target, form string) *httptest.ResponseRecorder {
	t.Helper()
	e.jti++
	now := e.clock.Now()
	assertion := e.signTyp(t, jose.RS256, e.key, "JWT", map[string]any{
		"iss": jarHTTPClient, "sub": jarHTTPClient, "aud": issuer + "/oauth/token",
		"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "jti": "jar-http-" + strconv.Itoa(e.jti),
	})
	v, err := url.ParseQuery(form)
	if err != nil {
		t.Fatal(err)
	}
	v.Set("client_id", jarHTTPClient)
	v.Set("client_assertion_type", assertionTypeJWT)
	v.Set("client_assertion", assertion)
	return e.postForm(target, v.Encode())
}

func unsignedJAR(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(payload) + "."
}

// approve seeds the resource owner's approval of client-jar for scope and,
// when details is set, those exact authorization_details.
func (e *jarHTTPEnv) approve(t *testing.T, scope, details string) {
	t.Helper()
	approveClient(t, e.store, "user-1", jarHTTPClient, strings.Fields(authcode.ApprovalScope(authcode.AuthRequest{Scope: scope, AuthorizationDetails: details}))...)
}

// codeFrom asserts an authorize response is a redirect to the client with a
// code and returns the code and the redirect query.
func codeFrom(t *testing.T, raw string) (string, url.Values) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Host != "client.example" {
		t.Fatalf("Location = %q, want the client callback", raw)
	}
	c := u.Query().Get("code")
	if c == "" {
		t.Fatalf("no code in %q", raw)
	}
	return c, u.Query()
}

func noRedirect(t *testing.T, loc string) {
	t.Helper()
	if loc != "" {
		t.Fatalf("error was redirected to %q; request-object failures must not be", loc)
	}
}

func (e *jarHTTPEnv) introspect(t *testing.T, at string) map[string]any {
	t.Helper()
	rec := e.post(t, "/oauth/introspect", url.Values{"token": {at}}.Encode())
	if rec.Code != http.StatusOK {
		t.Fatalf("introspect = %d %s", rec.Code, rec.Body.String())
	}
	return jsonBody(t, rec)
}

func wantJSONArray(t *testing.T, got any, want string) {
	t.Helper()
	var w any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, w) {
		gb, _ := json.Marshal(got)
		t.Fatalf("authorization_details = %s, want %s", gb, want)
	}
}

// ---- discovery ----

func TestDiscoveryAdvertisesJARAndRARMetadata(t *testing.T) {
	for _, requireSigned := range []bool{false, true} {
		e := newJARHTTPEnv(t, requireSigned)
		m := jsonBody(t, e.get("/.well-known/oauth-authorization-server"))
		if m["request_parameter_supported"] != true || m["request_uri_parameter_supported"] != true {
			t.Fatalf("request parameter support = %v / %v", m["request_parameter_supported"], m["request_uri_parameter_supported"])
		}
		if m["require_signed_request_object"] != requireSigned {
			t.Fatalf("require_signed_request_object = %v, want %v", m["require_signed_request_object"], requireSigned)
		}
		wantJSONArray(t, m["request_object_signing_alg_values_supported"], `["RS256","ES256","PS256"]`)
		algs, _ := m["request_object_signing_alg_values_supported"].([]any)
		for _, a := range algs {
			if a == "none" || strings.HasPrefix(a.(string), "HS") {
				t.Fatalf("advertised unverifiable alg %v", a)
			}
		}
		wantJSONArray(t, m["authorization_details_types_supported"], `["openid","payment_initiation"]`)
	}
}

// ---- GET /oauth/authorize?request= ----

func TestAuthorizeWithSignedRequestObject(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	// Outer query parameters conflicting with the object are ignored.
	q := url.Values{"client_id": {jarHTTPClient}, "request": {e.signed(t, nil)},
		"scope": {"write"}, "state": {"outer"}, "redirect_uri": {"https://evil.example/cb"}}
	rec := e.get("/oauth/authorize?"+q.Encode(), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize = %d %s", rec.Code, rec.Body.String())
	}
	code, rq := codeFrom(t, rec.Header().Get("Location"))
	if rq.Get("state") != "jar-state" || rq.Get("iss") != issuer {
		t.Fatalf("redirect query = %v", rq)
	}
	tok := e.post(t, "/oauth/token", codeForm(code))
	if tok.Code != http.StatusOK {
		t.Fatalf("token = %d %s", tok.Code, tok.Body.String())
	}
	if body := jsonBody(t, tok); body["scope"] != "read" {
		t.Fatalf("token scope = %v, want the object's", body["scope"])
	}
}

func TestAuthorizeRequestObjectRejections(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := e.clock.Now()
	for _, tc := range []struct {
		name, client, object string
		status               int
		code                 string
	}{
		{"wrong aud", jarHTTPClient, e.signed(t, func(m map[string]any) { m["aud"] = "https://other.example" }), 400, "invalid_request_object"},
		{"wrong iss", jarHTTPClient, e.signed(t, func(m map[string]any) { m["iss"] = "client-public" }), 400, "invalid_request_object"},
		{"expired", jarHTTPClient, e.signed(t, func(m map[string]any) { m["exp"] = now.Add(-time.Minute).Unix() }), 400, "invalid_request_object"},
		{"missing exp", jarHTTPClient, e.signed(t, func(m map[string]any) { delete(m, "exp") }), 400, "invalid_request_object"},
		{"bad signature", jarHTTPClient, e.sign(t, jose.RS256, other, e.claims()), 400, "invalid_request_object"},
		{"unsupported alg", jarHTTPClient, e.sign(t, jose.HS256, []byte("hs256-key-material-padded-to-32-bytes"), e.claims()), 400, "invalid_request_object"},
		{"alg=none from confidential client", jarHTTPClient, unsignedJAR(t, e.claims()), 400, "invalid_request_object"},
		{"malformed", jarHTTPClient, "not.a-jwt", 400, "invalid_request_object"},
		{"wrong client_id claim", jarHTTPClient, e.signed(t, func(m map[string]any) { m["client_id"] = "client-public" }), 400, "invalid_request"},
		{"unknown client", "nobody", e.signed(t, nil), 401, "invalid_client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := url.Values{"client_id": {tc.client}, "request": {tc.object}}
			rec := e.get("/oauth/authorize?"+q.Encode(), cookie(c))
			noRedirect(t, rec.Header().Get("Location"))
			wantErrBody(t, rec, tc.status, tc.code)
		})
	}
	// request and request_uri together are refused, unredirected.
	q := url.Values{"client_id": {jarHTTPClient}, "request": {e.signed(t, nil)}, "request_uri": {authcode.RequestURIPrefix + "x"}}
	rec := e.get("/oauth/authorize?"+q.Encode(), cookie(c))
	noRedirect(t, rec.Header().Get("Location"))
	wantErrBody(t, rec, 400, "invalid_request")

	// A verified object with an invalid authorization parameter is a normal,
	// redirectable error to the object's (registered) redirect URI.
	q = url.Values{"client_id": {jarHTTPClient}, "request": {e.signed(t, func(m map[string]any) { m["response_type"] = "token" })}}
	rec = e.get("/oauth/authorize?"+q.Encode(), cookie(c))
	if loc := location(t, rec); loc.Host != "client.example" || loc.Query().Get("error") != "unsupported_response_type" || loc.Query().Get("state") != "jar-state" {
		t.Fatalf("Location = %v", loc)
	}
}

func TestAuthorizeUnsignedRequestObjectFromPublicClient(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	approveClient(t, e.store, "user-1", "client-public")
	c := e.login(t)
	obj := unsignedJAR(t, map[string]any{"client_id": "client-public", "response_type": "code", "redirect_uri": callback,
		"code_challenge": challenge, "code_challenge_method": "S256", "state": "u1"})
	q := url.Values{"client_id": {"client-public"}, "request": {obj}}.Encode()
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	noRedirect(t, rec.Header().Get("Location"))
	wantErrBody(t, rec, 400, "invalid_request_object")
	// PAR refuses the same unsecured object, also non-redirectably.
	rec = e.post(t, "/oauth/par", url.Values{"client_id": {"client-public"}, "request": {obj}}.Encode())
	noRedirect(t, rec.Header().Get("Location"))
	wantErrBody(t, rec, 400, "invalid_request_object")
	// Plain authorization requests from the public client still work.
	rec = e.get("/oauth/authorize?"+authQuery("client-public", callback, nil), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("plain public request status = %d, want 302", rec.Code)
	}
	if _, rq := codeFrom(t, rec.Header().Get("Location")); rq.Get("code") == "" {
		t.Fatalf("plain public request must still issue a code: %v", rq)
	}
}

func TestAuthorizeRequireSignedRequestObjectPolicy(t *testing.T) {
	e := newJARHTTPEnv(t, true)
	e.approve(t, "read", "")
	approveClient(t, e.store, "user-1", "client-public")
	c := e.login(t)

	// A plain query request is refused (redirected: client and URI are known).
	rec := e.get("/oauth/authorize?"+authQuery("client-public", callback, nil), cookie(c))
	if loc := location(t, rec); loc.Query().Get("error") != "invalid_request" || loc.Query().Has("code") {
		t.Fatalf("plain request under the policy: Location = %v", loc)
	}
	// alg=none is refused even from a public client.
	obj := unsignedJAR(t, map[string]any{"client_id": "client-public", "response_type": "code", "redirect_uri": callback,
		"code_challenge": challenge, "code_challenge_method": "S256"})
	rec = e.get("/oauth/authorize?"+url.Values{"client_id": {"client-public"}, "request": {obj}}.Encode(), cookie(c))
	noRedirect(t, rec.Header().Get("Location"))
	wantErrBody(t, rec, 400, "invalid_request_object")
	// A signed object still works.
	rec = e.get("/oauth/authorize?"+url.Values{"client_id": {jarHTTPClient}, "request": {e.signed(t, nil)}}.Encode(), cookie(c))
	codeFrom(t, rec.Header().Get("Location"))
	// A PAR without a request object is refused too.
	wantErrBody(t, e.post(t, "/oauth/par", parForm(nil)), 400, "invalid_request")
}

// ---- POST /oauth/par with request= then GET /oauth/authorize?request_uri= ----

func parForm(extra map[string]string) string {
	v := url.Values{"client_id": {jarHTTPClient}, "response_type": {"code"}, "redirect_uri": {callback},
		"scope": {"read"}, "state": {"s-par"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	for k, val := range extra {
		if val == "" {
			v.Del(k)
		} else {
			v.Set(k, val)
		}
	}
	return v.Encode()
}

func (e *jarHTTPEnv) push(t *testing.T, form string) string {
	t.Helper()
	rec := e.post(t, "/oauth/par", form)
	if rec.Code != http.StatusCreated {
		t.Fatalf("par = %d %s", rec.Code, rec.Body.String())
	}
	ru, _ := jsonBody(t, rec)["request_uri"].(string)
	if !strings.HasPrefix(ru, authcode.RequestURIPrefix) {
		t.Fatalf("request_uri = %q", ru)
	}
	return ru
}

func TestPARWithRequestObjectThenAuthorizeByRequestURI(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	ru := e.push(t, url.Values{"client_id": {jarHTTPClient}, "request": {e.signed(t, nil)}, "state": {"form-state"}}.Encode())
	q := url.Values{"client_id": {jarHTTPClient}, "request_uri": {ru}}.Encode()
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	code, rq := codeFrom(t, rec.Header().Get("Location"))
	if rq.Get("state") != "jar-state" {
		t.Fatalf("state = %q, want the object's", rq.Get("state"))
	}
	if tok := e.post(t, "/oauth/token", codeForm(code)); tok.Code != http.StatusOK {
		t.Fatalf("token = %d %s", tok.Code, tok.Body.String())
	}
	// Single use, and never redirected.
	rec = e.get("/oauth/authorize?"+q, cookie(c))
	noRedirect(t, rec.Header().Get("Location"))
	wantErrBody(t, rec, 400, "invalid_request_uri")
}

func TestPARRequestObjectRejections(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	for name, obj := range map[string]string{
		"wrong aud":    e.signed(t, func(m map[string]any) { m["aud"] = "https://other.example" }),
		"expired":      e.signed(t, func(m map[string]any) { m["exp"] = e.clock.Now().Add(-time.Second).Unix() }),
		"alg=none":     unsignedJAR(t, e.claims()),
		"malformed":    "abc",
		"nested ruri":  e.signed(t, func(m map[string]any) { m["request_uri"] = "urn:x" }),
		"bad typ/alg":  e.sign(t, jose.RS512, e.key, e.claims()),
		"missing iss":  e.signed(t, func(m map[string]any) { delete(m, "iss") }),
		"wrong issuer": e.signed(t, func(m map[string]any) { m["iss"] = "someone" }),
	} {
		t.Run(name, func(t *testing.T) {
			wantErrBody(t, e.post(t, "/oauth/par", url.Values{"client_id": {jarHTTPClient}, "request": {obj}}.Encode()), 400, "invalid_request_object")
		})
	}
	// Unknown or foreign request_uri at the authorization endpoint.
	c := e.login(t)
	rec := e.get("/oauth/authorize?"+url.Values{"client_id": {jarHTTPClient}, "request_uri": {authcode.RequestURIPrefix + "nope"}}.Encode(), cookie(c))
	noRedirect(t, rec.Header().Get("Location"))
	wantErrBody(t, rec, 400, "invalid_request_uri")
}

// ---- RFC 9396 over HTTP ----

func TestPARAuthorizationDetailsThroughConsentTokenRefreshAndIntrospection(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	// A scope-only approval exists; it must not cover the details.
	e.approve(t, "read", "")
	c := e.login(t)
	ru := e.push(t, parForm(map[string]string{"authorization_details": `[{"type":"payment_initiation","locations":["https://bank.example/pay"],"actions":["initiate"]}]`}))
	q := url.Values{"client_id": {jarHTTPClient}, "request_uri": {ru}}.Encode()

	detour := e.get("/oauth/authorize?"+q, cookie(c))
	if loc := location(t, detour); loc.Path != "/auth/consent" {
		t.Fatalf("details without approval: Location = %v, want the approval page", loc)
	}
	page := e.get(location(t, detour).String(), cookie(c))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "payment_initiation") || !strings.Contains(page.Body.String(), "https://bank.example/pay") {
		t.Fatalf("approval page does not show the details: %d %s", page.Code, page.Body.String())
	}
	f := consentFields(t, page.Body.String())
	f.Set("decision", "approve")
	back := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if back.Code != http.StatusFound {
		t.Fatalf("approve = %d %s", back.Code, back.Body.String())
	}
	rec := e.get(back.Header().Get("Location"), cookie(c))
	code, _ := codeFrom(t, rec.Header().Get("Location"))

	tok := e.post(t, "/oauth/token", codeForm(code))
	if tok.Code != http.StatusOK {
		t.Fatalf("token = %d %s", tok.Code, tok.Body.String())
	}
	body := jsonBody(t, tok)
	wantJSONArray(t, body["authorization_details"], rarHTTPPay)
	at, _ := body["access_token"].(string)
	rt, _ := body["refresh_token"].(string)
	in := e.introspect(t, at)
	if in["active"] != true {
		t.Fatalf("introspection = %v", in)
	}
	wantJSONArray(t, in["authorization_details"], rarHTTPPay)

	// Refresh: widening refused, omission inherits.
	wider := `[{"type":"payment_initiation","actions":["initiate"],"locations":["https://bank.example/pay"]},{"type":"openid"}]`
	wantErrBody(t, e.post(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "authorization_details": {wider}}.Encode()), 400, "invalid_authorization_details")
	r := e.post(t, "/oauth/token", refreshForm(rt, ""))
	if r.Code != http.StatusOK {
		t.Fatalf("refresh = %d %s", r.Code, r.Body.String())
	}
	rb := jsonBody(t, r)
	wantJSONArray(t, rb["authorization_details"], rarHTTPPay)
	wantJSONArray(t, e.introspect(t, rb["access_token"].(string))["authorization_details"], rarHTTPPay)
}

func TestTokenAuthorizationDetailsWideningOnCodeRedemption(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	canonical := rarHTTPPay
	e.approve(t, "read", canonical)
	c := e.login(t)
	authorizeCode := func() string {
		t.Helper()
		ru := e.push(t, parForm(map[string]string{"authorization_details": canonical}))
		rec := e.get("/oauth/authorize?"+url.Values{"client_id": {jarHTTPClient}, "request_uri": {ru}}.Encode(), cookie(c))
		code, _ := codeFrom(t, rec.Header().Get("Location"))
		return code
	}
	wantErrBody(t, e.post(t, "/oauth/token", codeForm(authorizeCode(), "authorization_details", `[{"type":"openid"}]`)), 400, "invalid_authorization_details")
	// The exact granted value is accepted on redemption.
	ok := e.post(t, "/oauth/token", codeForm(authorizeCode(), "authorization_details", canonical))
	if ok.Code != http.StatusOK {
		t.Fatalf("redeem with granted details = %d %s", ok.Code, ok.Body.String())
	}
	wantJSONArray(t, jsonBody(t, ok)["authorization_details"], canonical)
}

func TestAuthorizationDetailsValidationOverHTTP(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	for name, details := range map[string]string{
		"malformed JSON": `[{"type":`,
		"missing type":   `[{"actions":["x"]}]`,
		"unknown type":   `[{"type":"account_information"}]`,
		"invalid field":  `[{"type":"openid","actions":"read"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			wantErrBody(t, e.post(t, "/oauth/par", parForm(map[string]string{"authorization_details": details})), 400, "invalid_authorization_details")
			// Front channel: the client and redirect URI are trusted, so the
			// error is redirected.
			q := authQuery(jarHTTPClient, callback, map[string]string{"authorization_details": details})
			loc := location(t, e.get("/oauth/authorize?"+q, cookie(c)))
			if loc.Host != "client.example" || loc.Query().Get("error") != "invalid_authorization_details" || loc.Query().Has("code") {
				t.Fatalf("Location = %v", loc)
			}
		})
	}
}

func TestSignedRequestObjectCarriesAuthorizationDetails(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", rarHTTPPay)
	c := e.login(t)
	obj := e.signed(t, func(m map[string]any) {
		m["authorization_details"] = []any{map[string]any{"type": rarHTTPType, "actions": []string{"initiate"}, "locations": []string{"https://bank.example/pay"}}}
	})
	rec := e.get("/oauth/authorize?"+url.Values{"client_id": {jarHTTPClient}, "request": {obj}}.Encode(), cookie(c))
	code, _ := codeFrom(t, rec.Header().Get("Location"))
	tok := e.post(t, "/oauth/token", codeForm(code))
	if tok.Code != http.StatusOK {
		t.Fatalf("token = %d %s", tok.Code, tok.Body.String())
	}
	body := jsonBody(t, tok)
	wantJSONArray(t, body["authorization_details"], rarHTTPPay)
	wantJSONArray(t, e.introspect(t, body["access_token"].(string))["authorization_details"], rarHTTPPay)
}

// ---- OIDC Core §3.1.2.1 prompt over request objects and PAR ----

// prompt is validated the same way whether it comes from a request object or
// PAR: an unknown value (or none combined with another) is invalid_request,
// delivered to the validated redirect URI with state and iss.
func TestRequestObjectPromptRejectsInvalidValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  string
	}{
		{"unknown", "bogus"},
		{"none with login", "none login"},
		{"none with consent", "none consent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newJARHTTPEnv(t, false)
			e.approve(t, "read", "")
			c := e.login(t)
			obj := e.signed(t, func(m map[string]any) { m["prompt"] = tc.val })
			q := url.Values{"client_id": {jarHTTPClient}, "request": {obj}}
			rec := e.get("/oauth/authorize?"+q.Encode(), cookie(c))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
			}
			loc := location(t, rec)
			if loc.Query().Get("error") != "invalid_request" ||
				loc.Query().Get("state") != "jar-state" ||
				loc.Query().Get("iss") == "" ||
				loc.Query().Has("code") {
				t.Fatalf("Location = %q, want invalid_request with state and iss", loc)
			}
		})
	}
}

// A request object's prompt=none with a stored approval still forbids the
// consent page: a missing approval is consent_required (never a page) and the
// error reaches the object's redirect URI, with no loop. With an approval
// present, prompt=none issues a code directly.
func TestRequestObjectPromptNoneNeverShowsConsentPage(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	c := e.login(t)
	// No approval: prompt=none → consent_required to the callback.
	obj := e.signed(t, func(m map[string]any) { m["prompt"] = "none" })
	q := url.Values{"client_id": {jarHTTPClient}, "request": {obj}}
	rec := e.get("/oauth/authorize?"+q.Encode(), cookie(c))
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") ||
		loc.Query().Get("error") != "consent_required" ||
		loc.Query().Get("state") != "jar-state" ||
		loc.Query().Get("iss") == "" ||
		loc.Path == "/auth/consent" {
		t.Fatalf("Location = %q, want consent_required to the callback, never the consent page", loc)
	}
	// With an approval, prompt=none issues a code directly.
	e.approve(t, "read", "")
	rec = e.get("/oauth/authorize?"+q.Encode(), cookie(c))
	if _, rq := codeFrom(t, rec.Header().Get("Location")); rq.Get("state") != "jar-state" {
		t.Fatalf("approved prompt=none should issue a code, got %q", rec.Header().Get("Location"))
	}
}

// A request object's prompt=consent forces the consent page even with a stored
// approval, exactly once: after the approve the approval is refreshed and the
// re-presented object issues a code without looping back to the consent page.
func TestRequestObjectPromptConsentOneShot(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	// Sanity: without prompt, the stored approval issues a code directly.
	objPlain := e.signed(t, nil)
	if rec := e.get("/oauth/authorize?"+url.Values{"client_id": {jarHTTPClient}, "request": {objPlain}}.Encode(), cookie(c)); !strings.Contains(rec.Header().Get("Location"), "code=") {
		t.Fatalf("stored approval should skip consent, got %q", rec.Header().Get("Location"))
	}
	// prompt=consent forces the page despite the stored approval.
	obj := e.signed(t, func(m map[string]any) { m["prompt"] = "consent" })
	q := url.Values{"client_id": {jarHTTPClient}, "request": {obj}}.Encode()
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/consent" || loc.Host != "" {
		t.Fatalf("Location = %q, want the same-origin consent page despite a stored approval", loc)
	}
	page := e.get(loc.String(), cookie(c))
	if page.Code != http.StatusOK {
		t.Fatalf("consent page = %d %s", page.Code, page.Body.String())
	}
	f := consentFields(t, page.Body.String())
	f.Set("decision", "approve")
	approved := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if approved.Code != http.StatusFound {
		t.Fatalf("approve = %d %s", approved.Code, approved.Body.String())
	}
	// The post-approval continuation must issue a code, never re-show consent.
	done := e.get(approved.Header().Get("Location"), cookie(c))
	if got := location(t, done); got.Host != "client.example" || got.Query().Get("code") == "" || got.Path == "/auth/consent" {
		t.Fatalf("after approval Location = %q, want a code with no consent loop", got)
	}
}

// A pushed request's prompt must be validated: an unknown value is refused at
// push time as invalid_request.
func TestPARPromptRejectsInvalidValues(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	for _, val := range []string{"bogus", "none login"} {
		rec := e.post(t, "/oauth/par", parForm(map[string]string{"prompt": val}))
		wantErrBody(t, rec, 400, "invalid_request")
	}
}

// A pushed request's prompt=consent forces the consent page even with a stored
// approval, exactly once: after the approve the request redeems into a code
// without looping back to consent.
func TestPARPromptConsentOneShot(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	ru := e.push(t, parForm(map[string]string{"prompt": "consent"}))
	q := url.Values{"client_id": {jarHTTPClient}, "request_uri": {ru}}.Encode()
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/consent" || loc.Host != "" {
		t.Fatalf("Location = %q, want the same-origin consent page despite a stored approval", loc)
	}
	page := e.get(loc.String(), cookie(c))
	if page.Code != http.StatusOK {
		t.Fatalf("consent page = %d %s", page.Code, page.Body.String())
	}
	f := consentFields(t, page.Body.String())
	f.Set("decision", "approve")
	approved := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if approved.Code != http.StatusFound {
		t.Fatalf("approve = %d %s", approved.Code, approved.Body.String())
	}
	done := e.get(approved.Header().Get("Location"), cookie(c))
	if got := location(t, done); got.Host != "client.example" || got.Query().Get("code") == "" || got.Path == "/auth/consent" {
		t.Fatalf("after approval Location = %q, want a code with no consent loop", got)
	}
}

// A request object's prompt claim must be a string: a boolean or null prompt
// is refused as invalid_request_object (never silently discarded so the prompt
// vanishes and is treated as absent).
func TestRequestObjectPromptRejectsNonStringClaim(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  any
	}{
		{"boolean", true},
		{"null", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newJARHTTPEnv(t, false)
			e.approve(t, "read", "")
			c := e.login(t)
			obj := e.signed(t, func(m map[string]any) { m["prompt"] = tc.val })
			q := url.Values{"client_id": {jarHTTPClient}, "request": {obj}}
			rec := e.get("/oauth/authorize?"+q.Encode(), cookie(c))
			// A request object's prompt failure is non-redirectable: the
			// redirect URI is inside the untrusted object.
			if rec.Header().Get("Location") != "" || !strings.Contains(rec.Body.String(), "invalid_request_object") {
				t.Fatalf("status = %d, body %q, want a local invalid_request_object", rec.Code, rec.Body.String())
			}
		})
	}
}

// prompt=select_account on a signed (by-value) request object forces
// re-authentication even with a live session and a stored approval —
// select_account is honoured on every transport (only prompt=login on a
// by-value object is exempt per task scope §4).
func TestRequestObjectPromptSelectAccountForcesReauth(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	obj := e.signed(t, func(m map[string]any) { m["prompt"] = "select_account" })
	q := url.Values{"client_id": {jarHTTPClient}, "request": {obj}}
	rec := e.get("/oauth/authorize?"+q.Encode(), cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/login" || strings.Contains(loc.String(), "code=") {
		t.Fatalf("Location = %q, want the login page (select_account forces re-auth)", loc)
	}
}

// A pushed request carrying prompt=login forces re-authentication even with a
// live session and stored approval: the login detour consumes prompt=login, and
// the post-login authorize redeems a code. Login (and select_account) are
// honoured on PAR, never ignored.
func TestPARPromptLoginForcesReauth(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	ru := e.push(t, parForm(map[string]string{"prompt": "login"}))
	q := url.Values{"client_id": {jarHTTPClient}, "request_uri": {ru}}.Encode()
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/login" || strings.Contains(loc.String(), "code=") {
		t.Fatalf("Location = %q, want the login page (prompt=login forces re-auth)", loc)
	}
	// Re-login through the pending-return cookie, then the request redeems.
	pendingCookie := cookieFromResponse(t, rec)
	login := e.postForm("/auth/login", url.Values{"username": {"alice"}, "password": {"test-only-password"}}.Encode(), cookie(pendingCookie))
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %s", login.Code, login.Body.String())
	}
	back := location(t, login)
	rec = e.get(back.String(), cookie(cookieFromResponse(t, login)))
	if got := location(t, rec); got.Host != "client.example" || got.Query().Get("code") == "" {
		t.Fatalf("carried request Location = %q, want a code", got)
	}
}

// Denying a forced consent on a pushed request delivers access_denied to the
// pushed callback with state and iss — never a local HTTP 403 (OIDC Core
// §3.1.2.6).
func TestPARPromptConsentDenyRedirectsAccessDenied(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	ru := e.push(t, parForm(map[string]string{"prompt": "consent", "state": "s-par-deny"}))
	q := url.Values{"client_id": {jarHTTPClient}, "request_uri": {ru}}.Encode()
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/consent" {
		t.Fatalf("Location = %q, want the consent page", loc)
	}
	page := e.get(loc.String(), cookie(c))
	if page.Code != http.StatusOK {
		t.Fatalf("consent page = %d", page.Code)
	}
	f := consentFields(t, page.Body.String())
	f.Set("decision", "deny")
	denied := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if denied.Code != http.StatusFound {
		t.Fatalf("deny = %d %s (want a redirect, not a local 403)", denied.Code, denied.Body.String())
	}
	deniedLoc := location(t, denied)
	if deniedLoc.Host != "client.example" || deniedLoc.Query().Get("error") != "access_denied" || deniedLoc.Query().Get("state") != "s-par-deny" || deniedLoc.Query().Get("iss") == "" || deniedLoc.Query().Has("code") {
		t.Fatalf("deny Location = %q, want access_denied to the callback with state and iss", deniedLoc)
	}
}

// Combining login and select_account in a by-value request object must still
// demand re-authentication (and return access_denied when login is disabled):
// the task-scope §4 exemption applies ONLY to prompt=login without
// select_account. Furthermore, a completed by-value JAR select_account binding
// is single-use and cannot mint a second code on replay.
func TestRequestObjectPromptLoginAndSelectAccountNotExemptAndSingleUse(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	c := e.login(t)
	obj := e.signed(t, func(m map[string]any) { m["prompt"] = "login select_account" })
	q := url.Values{"client_id": {jarHTTPClient}, "request": {obj}}.Encode()

	// With login disabled, select_account cannot be satisfied -> access_denied.
	off := e.withoutLogin()
	refused := off.get("/oauth/authorize?"+q, cookie(c))
	if loc := location(t, refused); loc.Host != "client.example" || loc.Query().Get("error") != "access_denied" || loc.Query().Has("code") {
		t.Fatalf("disabled-login Location = %q, want access_denied without code", loc)
	}

	// With login enabled, forces re-authentication.
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	loc := location(t, rec)
	if rec.Code != http.StatusFound || loc.Path != "/auth/login" || loc.Query().Has("code") {
		t.Fatalf("Location = %q, want /auth/login", loc)
	}
	rq := loc.Query().Get("return_query")
	login := e.postForm("/auth/login", url.Values{
		"username": {"alice"}, "password": {"test-only-password"}, "return_query": {rq},
	}.Encode())
	if login.Code != http.StatusFound {
		t.Fatalf("login = %d %s", login.Code, login.Body.String())
	}
	freshCookie := cookieFromResponse(t, login)
	back := location(t, login)
	done := e.get(back.String(), cookie(freshCookie))
	if got := location(t, done); got.Host != "client.example" || got.Query().Get("code") == "" {
		t.Fatalf("post-login Location = %q, want a code", got)
	}
	// Replaying the completed continuation must not mint a second code.
	replay := e.get(back.String(), cookie(freshCookie))
	if got := location(t, replay); got.Path != "/auth/login" || got.Query().Has("code") {
		t.Fatalf("replayed JAR select_account Location = %q, want /auth/login", got)
	}
}

// By-value JAR prompt=consent is single-use: repeating the approval POST at a
// later second cannot mint a second completion binding or code, and smuggling
// client-jar's consent demand onto a client-public consent form is refused.
func TestRequestObjectPromptConsentSingleUseAndCrossClientBound(t *testing.T) {
	e := newJARHTTPEnv(t, false)
	e.approve(t, "read", "")
	approveClient(t, e.store, "user-1", "client-public")
	c := e.login(t)

	obj := e.signed(t, func(m map[string]any) { m["prompt"] = "consent" })
	q := url.Values{"client_id": {jarHTTPClient}, "request": {obj}}.Encode()
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	loc := location(t, rec)
	if loc.Path != "/auth/consent" {
		t.Fatalf("Location = %q, want /auth/consent", loc)
	}
	rqVals, err := url.ParseQuery(loc.Query().Get("return_query"))
	if err != nil {
		t.Fatal(err)
	}
	demandJAR := rqVals.Get("_consent")
	if demandJAR == "" {
		t.Fatalf("missing _consent demand in %q", loc)
	}

	// Smuggling client-jar's _consent demand onto a consent form displaying
	// client-public must strip the foreign demand and never mint a binding.
	smuggled := authQuery("client-public", callback, map[string]string{"prompt": "consent"}) + "&_consent=" + url.QueryEscape(demandJAR)
	pubPage := e.get("/auth/consent?return_query="+url.QueryEscape(smuggled), cookie(c))
	if pubPage.Code != http.StatusOK {
		t.Fatalf("public consent page = %d", pubPage.Code)
	}
	pubFields := consentFields(t, pubPage.Body.String())
	if strings.Contains(pubFields.Get("return_query"), "_consent=") {
		t.Fatalf("public form kept foreign _consent demand: %q", pubFields.Get("return_query"))
	}
	// Even a direct POST with a matching CSRF for a tampered return_query
	// carrying client-jar's demand against client-public must be rejected 403.
	tamperedRQ := url.Values{
		"client_id": {"client-public"}, "redirect_uri": {callback}, "response_type": {"code"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "state": {"s1"},
		"prompt": {"consent"}, "_consent": {demandJAR},
	}.Encode()
	badPost := e.postForm("/auth/consent", url.Values{
		"return_query": {tamperedRQ},
		"csrf":         {e.sess.CSRFToken("alice", "consent|"+tamperedRQ)},
		"decision":     {"approve"},
	}.Encode(), cookie(c))
	if badPost.Code != http.StatusForbidden {
		t.Fatalf("cross-client demand POST = %d %s, want 403", badPost.Code, badPost.Body.String())
	}

	// Now complete legitimate client-jar consent once, then verify repeating the
	// approval POST cannot produce a second code.
	page := e.get(loc.String(), cookie(c))
	if page.Code != http.StatusOK {
		t.Fatalf("consent page = %d", page.Code)
	}
	f := consentFields(t, page.Body.String())
	f.Set("decision", "approve")
	ap1 := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if ap1.Code != http.StatusFound {
		t.Fatalf("approve 1 = %d", ap1.Code)
	}
	done1 := e.get(ap1.Header().Get("Location"), cookie(c))
	if got := location(t, done1); got.Host != "client.example" || got.Query().Get("code") == "" {
		t.Fatalf("first completion Location = %q, want code", got)
	}
	e.clock.t = e.clock.t.Add(2 * time.Second)
	ap2 := e.postForm("/auth/consent", f.Encode(), cookie(c))
	if ap2.Code != http.StatusFound {
		t.Fatalf("approve 2 = %d", ap2.Code)
	}
	done2 := e.get(ap2.Header().Get("Location"), cookie(c))
	if got := location(t, done2); got.Path != "/auth/consent" || got.Query().Has("code") {
		t.Fatalf("repeated JAR approve POST Location = %q, want /auth/consent (no second code)", got)
	}
}

// PAR and pushed JAR with repeated outer query parameters (state, response_type,
// scope) must keep one stable effective-request fingerprint across login and
// consent so neither interaction is demanded twice.
func TestPushedPromptWithOuterParamsStableAcrossLoginAndConsent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pushedJAR bool
		prompt    string
		needLogin bool
	}{
		{"PAR consent", false, "consent", false},
		{"PAR login consent", false, "login consent", true},
		{"PAR select_account consent", false, "select_account consent", true},
		{"pushed JAR consent", true, "consent", false},
		{"pushed JAR login consent", true, "login consent", true},
		{"pushed JAR select_account consent", true, "select_account consent", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newJARHTTPEnv(t, false)
			e.approve(t, "read", "")
			c := e.login(t)
			var ru string
			var wantState string
			if tc.pushedJAR {
				obj := e.signed(t, func(m map[string]any) { m["prompt"] = tc.prompt })
				ru = e.push(t, url.Values{"request": {obj}}.Encode())
				wantState = "jar-state"
			} else {
				ru = e.push(t, parForm(map[string]string{"prompt": tc.prompt}))
				wantState = "s-par"
			}
			// Include matching outer query params (state, response_type, scope)
			// that are omitted from the internal continuation URL.
			q := url.Values{
				"client_id":     {jarHTTPClient},
				"request_uri":   {ru},
				"state":         {wantState},
				"response_type": {"code"},
				"scope":         {"read"},
			}.Encode()

			curCookie := c
			rec := e.get("/oauth/authorize?"+q, cookie(curCookie))
			loc := location(t, rec)
			if tc.needLogin {
				if rec.Code != http.StatusFound || loc.Path != "/auth/login" {
					t.Fatalf("step 1 Location = %q, want /auth/login", loc)
				}
				login := e.postForm("/auth/login", url.Values{
					"username": {"alice"}, "password": {"test-only-password"},
					"return_query": {loc.Query().Get("return_query")},
				}.Encode())
				if login.Code != http.StatusFound {
					t.Fatalf("login = %d %s", login.Code, login.Body.String())
				}
				curCookie = cookieFromResponse(t, login)
				rec = e.get(location(t, login).String(), cookie(curCookie))
				loc = location(t, rec)
			}
			if rec.Code != http.StatusFound || loc.Path != "/auth/consent" {
				t.Fatalf("consent step Location = %q, want /auth/consent (no second login)", loc)
			}
			page := e.get(loc.String(), cookie(curCookie))
			if page.Code != http.StatusOK {
				t.Fatalf("consent page = %d %s", page.Code, page.Body.String())
			}
			f := consentFields(t, page.Body.String())
			f.Set("decision", "approve")
			ap := e.postForm("/auth/consent", f.Encode(), cookie(curCookie))
			if ap.Code != http.StatusFound {
				t.Fatalf("approve = %d %s", ap.Code, ap.Body.String())
			}
			done := e.get(ap.Header().Get("Location"), cookie(curCookie))
			got := location(t, done)
			if got.Host != "client.example" || got.Query().Get("code") == "" || got.Query().Get("state") != wantState {
				t.Fatalf("final Location = %q, want code with state=%q in a single pass", got, wantState)
			}
		})
	}
}
