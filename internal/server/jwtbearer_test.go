package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/session"
)

// HTTP-level coverage for RFC 7523 §2.1 (JWT-bearer authorization grant) and
// §2.2 (private_key_jwt client authentication). Expected contract scenario IDs
// are draft at the current pin, so no profile claim is added:
// jwt-bearer/basic, jwt-bearer/replay, jwt-bearer/expired, jwt-bearer/audience,
// private-key-jwt/basic, private-key-jwt/replay.

const (
	grantJWTBearer     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	assertionTypeJWT   = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	jwtClientSecret    = "jwt-client-secret"
	jwtIssuerURI       = "https://trusted.example"
	jwtIssuerJWKSURI   = "https://trusted.example/jwks"
	jwtBearerUserID    = "jwt-user"
	jwtBearerPrincipal = "jwt-principal"
)

type jwtTestKeys struct {
	priv     *ecdsa.PrivateKey
	jwksJSON string
}

func newJWTCaller(t *testing.T) jwtTestKeys {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := jose.JSONWebKey{
		Key: &key.PublicKey, KeyID: "jwt-key", Use: "sig", Algorithm: string(jose.ES256),
	}
	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pub}})
	if err != nil {
		t.Fatal(err)
	}
	return jwtTestKeys{priv: key, jwksJSON: string(raw)}
}

// signAssertion builds an ES256 compact JWT with the supplied claims. The
// caller changes time/audience fields to exercise the negative cases.
func (k jwtTestKeys) signAssertion(t *testing.T, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: k.priv},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "jwt-key"),
	)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (k jwtTestKeys) assertion(t *testing.T, iss, sub, aud, jti string, now time.Time) string {
	t.Helper()
	return k.signAssertion(t, map[string]any{
		"iss": iss, "sub": sub, "aud": aud,
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": jti,
	})
}

func newJWTEnv(t *testing.T) (*tokenEnv, jwtTestKeys) {
	t.Helper()
	e := newTokenEnv(t)
	keys := newJWTCaller(t)
	ctx := context.Background()

	privateClient := oauth.Client{
		ID: "jwt-private", AuthMethod: oauth.MethodPrivateKeyJWT,
		JWKS: keys.jwksJSON, GrantTypes: []string{"client_credentials"},
		Scopes: []string{"read"},
	}
	bearerClient := oauth.Client{
		ID: "jwt-bearer-client", SecretHash: mustJWTSecretHash(t),
		AuthMethod: "client_secret_basic", GrantTypes: []string{"client_credentials", grantJWTBearer},
		Scopes: []string{"read"},
	}
	for _, c := range []oauth.Client{privateClient, bearerClient} {
		if err := e.store.Clients().Create(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.store.Users().Create(ctx, oauth.User{
		ID: jwtBearerUserID, Username: jwtBearerPrincipal, Scopes: []string{"read"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.TrustedIssuers().Put(ctx, oauth.TrustedIssuer{
		ID: "trusted-1", Issuer: jwtIssuerURI, JWKSURI: jwtIssuerJWKSURI,
		Enabled: true, AllowedClientIDs: []string{bearerClient.ID},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.JWKSCache().Seed(jwtIssuerJWKSURI, keys.jwksJSON); err != nil {
		t.Fatal(err)
	}
	return e, keys
}

func mustJWTSecretHash(t *testing.T) string {
	t.Helper()
	h, err := secret.Hash(oauth.CryptoRandom{}, jwtClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHTTPPrivateKeyJWTAuthenticatesAndRejectsReplay(t *testing.T) {
	e, keys := newJWTEnv(t)
	now := e.clock.Now()
	clientAssertion := keys.assertion(t, "jwt-private", "jwt-private", issuer+"/oauth/token", "client-jti-1", now)
	v := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {"jwt-private"},
		"client_assertion_type": {assertionTypeJWT},
		"client_assertion":      {clientAssertion},
	}
	post := func(v url.Values) (int, map[string]any) {
		rec := e.postForm("/oauth/token", v.Encode())
		return rec.Code, jsonBody(t, rec)
	}
	status, body := post(v)
	if status != http.StatusOK {
		t.Fatalf("private_key_jwt = %d %v", status, body)
	}
	if _, ok := body["access_token"].(string); !ok {
		t.Fatalf("no access_token: %v", body)
	}
	status, body = post(v)
	if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("replayed assertion = %d %v, want 401 invalid_client", status, body)
	}
}

func TestHTTPJWTBearerGrantAndReplay(t *testing.T) {
	e, keys := newJWTEnv(t)
	now := e.clock.Now()
	assertion := keys.assertion(t, jwtIssuerURI, jwtBearerUserID, issuer+"/oauth/token", "grant-jti-1", now)
	v := url.Values{
		"grant_type": {grantJWTBearer},
		"scope":      {"read"},
		"assertion":  {assertion},
	}
	post := func(v url.Values) (int, map[string]any) {
		rec := e.postForm("/oauth/token", v.Encode(), basic("jwt-bearer-client", jwtClientSecret))
		return rec.Code, jsonBody(t, rec)
	}
	status, body := post(v)
	if status != http.StatusOK {
		t.Fatalf("jwt-bearer grant = %d %v", status, body)
	}
	if _, ok := body["access_token"].(string); !ok {
		t.Fatalf("no access_token: %v", body)
	}
	status, body = post(v)
	if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("replayed grant = %d %v, want 400 invalid_grant", status, body)
	}
}

func TestHTTPJWTBearerRejectsInvalidAssertions(t *testing.T) {
	e, keys := newJWTEnv(t)
	now := e.clock.Now()
	post := func(assertion string) (int, map[string]any) {
		v := url.Values{"grant_type": {grantJWTBearer}, "scope": {"read"}, "assertion": {assertion}}
		rec := e.postForm("/oauth/token", v.Encode(), basic("jwt-bearer-client", jwtClientSecret))
		return rec.Code, jsonBody(t, rec)
	}

	cases := []struct {
		name      string
		assertion string
	}{
		{"expired", keys.signAssertion(t, map[string]any{
			"iss": jwtIssuerURI, "sub": jwtBearerUserID, "aud": issuer + "/oauth/token",
			"iat": now.Add(-time.Hour).Unix(), "exp": now.Add(-time.Minute).Unix(), "jti": "expired-1",
		})},
		{"wrong audience", keys.assertion(t, jwtIssuerURI, jwtBearerUserID, "https://elsewhere.example", "aud-1", now)},
		{"untrusted issuer", keys.assertion(t, "https://evil.example", jwtBearerUserID, issuer+"/oauth/token", "iss-1", now)},
		{"unknown subject", keys.assertion(t, jwtIssuerURI, "no-such-user", issuer+"/oauth/token", "sub-1", now)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, body := post(tc.assertion)
			if status != http.StatusBadRequest || body["error"] != "invalid_grant" {
				t.Fatalf("%s = %d %v, want 400 invalid_grant", tc.name, status, body)
			}
		})
	}
}

// Verify that a client not on the trusted-issuer allowlist is rejected.
func TestHTTPJWTBearerRejectsUnlistedClient(t *testing.T) {
	e, keys := newJWTEnv(t)
	if err := e.store.Clients().Create(context.Background(), oauth.Client{
		ID: "jwt-other-client", SecretHash: mustJWTSecretHash(t),
		AuthMethod: "client_secret_basic", GrantTypes: []string{grantJWTBearer}, Scopes: []string{"read"},
	}); err != nil {
		t.Fatal(err)
	}
	assertion := keys.assertion(t, jwtIssuerURI, jwtBearerUserID, issuer+"/oauth/token", "client-allow-1", e.clock.Now())
	v := url.Values{"grant_type": {grantJWTBearer}, "scope": {"read"}, "assertion": {assertion}}
	rec := e.postForm("/oauth/token", v.Encode(), basic("jwt-other-client", jwtClientSecret))
	if rec.Code != http.StatusBadRequest || jsonBody(t, rec)["error"] != "invalid_grant" {
		t.Fatalf("unlisted client = %d %s", rec.Code, rec.Body.String())
	}
}

// Guard against accidentally advertising a grant the service cannot handle.
func TestJWTBearerGrantIsDispatchable(t *testing.T) {
	if authcode.GrantJWTBearer != grantJWTBearer {
		t.Fatalf("grant constant %q != %q", authcode.GrantJWTBearer, grantJWTBearer)
	}
}

// RFC 9126 §2: at /oauth/par a private_key_jwt client assertion may target
// the issuer, the token endpoint, or the PAR endpoint. That extra audience is
// strictly local to PAR; token-lifecycle endpoints keep rejecting it.
func TestHTTPPrivateKeyJWTPARAudienceIsolation(t *testing.T) {
	e, keys := newJWTEnv(t)
	now := e.clock.Now()
	ctx := context.Background()
	if err := e.store.Clients().Create(ctx, oauth.Client{
		ID: "jwt-par", AuthMethod: oauth.MethodPrivateKeyJWT, JWKS: keys.jwksJSON,
		GrantTypes:   []string{"authorization_code", "client_credentials"},
		RedirectURIs: []string{callback}, Scopes: []string{"read"},
	}); err != nil {
		t.Fatal(err)
	}
	var seq int
	assertion := func(aud string) string {
		seq++
		return keys.assertion(t, "jwt-par", "jwt-par", aud, fmt.Sprintf("par-aud-%d", seq), now)
	}
	parFormFor := func(aud string) string {
		v := url.Values{
			"client_id":             {"jwt-par"},
			"client_assertion_type": {assertionTypeJWT},
			"client_assertion":      {assertion(aud)},
			"response_type":         {"code"}, "redirect_uri": {callback},
			"scope": {"read"}, "state": {"par-aud"},
			"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		}
		return v.Encode()
	}
	postForm := func(path, form string) (int, map[string]any) {
		rec := e.postForm(path, form)
		return rec.Code, jsonBody(t, rec)
	}
	postStatus := func(path, form string) int {
		rec := e.postForm(path, form)
		return rec.Code
	}
	for _, aud := range []string{issuer, issuer + "/oauth/token", issuer + "/oauth/par"} {
		status, body := postForm("/oauth/par", parFormFor(aud))
		if status != http.StatusCreated {
			t.Fatalf("PAR with aud %q = %d %v", aud, status, body)
		}
	}
	for _, aud := range []string{"https://wrong.example", ""} {
		status, body := postForm("/oauth/par", parFormFor(aud))
		if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("PAR with aud %q = %d %v, want 401 invalid_client", aud, status, body)
		}
	}
	for _, path := range []string{"/oauth/token", "/oauth/introspect", "/oauth/revoke"} {
		v := url.Values{
			"client_id":             {"jwt-par"},
			"client_assertion_type": {assertionTypeJWT},
			"client_assertion":      {assertion(issuer + "/oauth/par")},
		}
		if path == "/oauth/token" {
			v.Set("grant_type", "client_credentials")
			v.Set("scope", "read")
		} else {
			v.Set("token", "opaque-token-for-auth-check")
		}
		status, body := postForm(path, v.Encode())
		if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("%s with PAR aud = %d %v, want 401 invalid_client", path, status, body)
		}
	}
	// Positive controls on the lifecycle endpoints: the token audience works.
	for _, path := range []string{"/oauth/introspect", "/oauth/revoke"} {
		v := url.Values{
			"client_id":             {"jwt-par"},
			"client_assertion_type": {assertionTypeJWT},
			"client_assertion":      {assertion(issuer + "/oauth/token")},
			"token":                 {"opaque-token-for-auth-check"},
		}
		status := postStatus(path, v.Encode())
		if status != http.StatusOK {
			t.Fatalf("%s with token aud = %d, want 200", path, status)
		}
	}
}

// RFC 8414 §3 / RFC 9126 §2: an issuer configured with a trailing slash must
// still produce single-slash advertised endpoints, and those endpoints (not a
// doubled-slash URL) must be the audiences JWT client authentication accepts.
func TestHTTPTrailingSlashIssuerAudiences(t *testing.T) {
	const slashIssuer = issuer + "/"
	e := newTokenEnv(t)
	svc, err := authcode.New(authcode.Config{Store: e.store, Clock: e.clock, Random: oauth.CryptoRandom{}, Tokens: e.tokens, Issuer: slashIssuer})
	sess, sessErr := session.New([]byte("0123456789abcdef0123456789abcdef"), e.clock, true, e.store.Sessions())
	if err != nil || sessErr != nil {
		t.Fatalf("build slash-issuer env: %v / %v", err, sessErr)
	}
	e.h = server.New(server.Deps{Service: svc, Sessions: sess, Issuer: slashIssuer, Conformance: true, Tokens: e.tokens})
	keys := newJWTCaller(t)
	if err := e.store.Clients().Create(context.Background(), oauth.Client{ID: "jwt-par", AuthMethod: oauth.MethodPrivateKeyJWT,
		JWKS: keys.jwksJSON, GrantTypes: []string{"authorization_code", "client_credentials"}, RedirectURIs: []string{callback}, Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	meta := jsonBody(t, e.get("/.well-known/oauth-authorization-server"))
	if meta["token_endpoint"] != issuer+"/oauth/token" || meta["pushed_authorization_request_endpoint"] != issuer+"/oauth/par" {
		t.Fatalf("endpoints = %v / %v", meta["token_endpoint"], meta["pushed_authorization_request_endpoint"])
	}
	now := e.clock.Now()
	var seq int
	parForm := func(aud string) string {
		seq++
		return url.Values{"client_id": {"jwt-par"}, "client_assertion_type": {assertionTypeJWT},
			"client_assertion": {keys.assertion(t, "jwt-par", "jwt-par", aud, fmt.Sprintf("slash-%d", seq), now)},
			"response_type":    {"code"}, "redirect_uri": {callback}, "scope": {"read"}, "state": {"slash"},
			"code_challenge": {challenge}, "code_challenge_method": {"S256"}}.Encode()
	}
	for _, aud := range []string{slashIssuer, issuer + "/oauth/token", issuer + "/oauth/par"} {
		if rec := e.postForm("/oauth/par", parForm(aud)); rec.Code != http.StatusCreated {
			t.Fatalf("PAR aud %q = %d %s, want 201", aud, rec.Code, rec.Body.String())
		}
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"jwt-par"}, "client_assertion_type": {assertionTypeJWT},
		"client_assertion": {keys.assertion(t, "jwt-par", "jwt-par", issuer+"/oauth/token", "slash-token", now)}}
	if rec := e.postForm("/oauth/token", form.Encode()); rec.Code != http.StatusOK {
		t.Fatalf("/oauth/token aud = %d %s, want 200", rec.Code, rec.Body.String())
	}
}

func postRegistration(t *testing.T, e *tokenEnv, keys jwtTestKeys, jwks json.RawMessage) (int, map[string]any) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"redirect_uris":              []string{"https://client.example/dyn"},
		"client_name":                "jwt-dynamic",
		"token_endpoint_auth_method": oauth.MethodPrivateKeyJWT,
		"grant_types":                []string{"authorization_code"},
		"jwks":                       jwks,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := e.postJSON("/connect/register", string(body))
	return rec.Code, jsonBody(t, rec)
}

func TestHTTPRegisterPrivateKeyJWTClient(t *testing.T) {
	e, keys := newJWTEnv(t)
	status, body := postRegistration(t, e, keys, json.RawMessage(keys.jwksJSON))
	if status != http.StatusCreated {
		t.Fatalf("registration = %d %v", status, body)
	}
	if body["token_endpoint_auth_method"] != oauth.MethodPrivateKeyJWT {
		t.Fatalf("wrong auth method: %v", body)
	}
	if body["client_secret"] != nil {
		t.Fatalf("private_key_jwt client must not get a secret: %v", body)
	}
}

func TestHTTPRegisterRejectsPrivateJWK(t *testing.T) {
	e, _ := newJWTEnv(t)
	private := json.RawMessage(`{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"private","kid":"pubkey","use":"sig","alg":"ES256"}]}`)
	status, body := postRegistration(t, e, jwtTestKeys{}, private)
	if status != http.StatusBadRequest || body["error"] != "invalid_client_metadata" {
		t.Fatalf("private JWK registration = %d %v, want 400 invalid_client_metadata", status, body)
	}
}
