package authcode

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

type assertionEnv struct {
	svc *Service
	st  oauth.Store
}

func newAssertionEnv(t *testing.T, cache *jwtassert.Cache) *assertionEnv {
	t.Helper()
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc, err := New(Config{
		Store: st, Clock: oauth.SystemClock{}, Random: oauth.CryptoRandom{},
		JWKSCache: cache, Issuer: "https://as.example", TokenEndpoint: "https://as.example/oauth/token",
	})
	if err != nil {
		t.Fatal(err)
	}
	return &assertionEnv{svc: svc, st: st}
}

func signingKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: &jose.JSONWebKey{
		Key: key, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig",
	}}, (&jose.SignerOptions{}).WithType("JWT"))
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

func publicJWKS(t *testing.T, key *rsa.PrivateKey, kid string) string {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hashSecret(t *testing.T, secretValue string) string {
	t.Helper()
	h, err := secret.Hash(oauth.CryptoRandom{}, secretValue)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func params(t *testing.T, values map[string]string) oauth.Params {
	t.Helper()
	q := url.Values{}
	for k, v := range values {
		q.Set(k, v)
	}
	p, err := oauth.ParseParams(q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func oauthCode(err error) string {
	if e := oauth.AsError(err); e != nil {
		return string(e.Code)
	}
	return ""
}

func TestPrivateKeyJWTAuthenticatesAndBlocksReplay(t *testing.T) {
	e := newAssertionEnv(t, nil)
	key := signingKey(t)
	now := time.Now()
	if err := e.st.Clients().Create(context.Background(), oauth.Client{
		ID: "svc-1", Name: "service", AuthMethod: "private_key_jwt", Public: false,
		GrantTypes: []string{GrantClientCredentials}, Scopes: []string{"read"},
		JWKS: publicJWKS(t, key, "key-1"),
	}); err != nil {
		t.Fatal(err)
	}
	assertion := sign(t, key, "key-1", map[string]any{
		"iss": "svc-1", "sub": "svc-1", "aud": "https://as.example/oauth/token",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "jti": "client-jti-1",
	})
	call := func() error {
		_, err := e.svc.Token(context.Background(), "", params(t, map[string]string{
			"grant_type": "client_credentials", "scope": "read", "client_id": "svc-1",
			"client_assertion_type": assertionType, "client_assertion": assertion,
		}))
		return err
	}
	if err := call(); err != nil {
		t.Fatalf("private_key_jwt token: %v", err)
	}
	if code := oauthCode(call()); code != "invalid_client" {
		t.Fatalf("replayed client assertion code = %q", code)
	}
}

func TestJWTBearerGrantFromTrustedIssuer(t *testing.T) {
	key := signingKey(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=300")
		_, _ = w.Write([]byte(publicJWKS(t, key, "issuer-key")))
	}))
	defer srv.Close()
	e := newAssertionEnv(t, jwtassert.NewCache(srv.Client(), true))
	ctx := context.Background()
	if err := e.st.Clients().Create(ctx, oauth.Client{
		ID: "client-1", Name: "web", AuthMethod: MethodPost,
		SecretHash: hashSecret(t, "secret"), // bcrypt of "secret"
		GrantTypes: []string{GrantJWTBearer}, Scopes: []string{"read"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Users().Create(ctx, oauth.User{ID: "user-1", Username: "user-1", Email: "user@example.com", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.TrustedIssuers().Put(ctx, oauth.TrustedIssuer{
		ID: "issuer-1", Issuer: "https://issuer.example", JWKSURI: srv.URL + "/jwks",
		AllowedAudiences: []string{}, SubjectMapping: "sub", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	assertion := sign(t, key, "issuer-key", map[string]any{
		"iss": "https://issuer.example", "sub": "user-1", "aud": "https://as.example/oauth/token",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "jti": "grant-jti-1",
	})
	p := params(t, map[string]string{
		"grant_type": GrantJWTBearer, "assertion": assertion, "scope": "read",
		"client_id": "client-1", "client_secret": "secret",
	})
	resp, err := e.svc.Token(ctx, "", p)
	if err != nil {
		t.Fatalf("jwt-bearer token: %v", err)
	}
	if resp.AccessToken == "" || resp.RefreshToken != "" {
		t.Fatalf("response = %+v", resp)
	}
	if code := oauthCode(func() error { _, err := e.svc.Token(ctx, "", p); return err }()); code != "invalid_grant" {
		t.Fatalf("replayed assertion code = %q", code)
	}
}

func TestJWTBearerGrantRequiresAllowedClient(t *testing.T) {
	key := signingKey(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(publicJWKS(t, key, "issuer-key")))
	}))
	defer srv.Close()
	e := newAssertionEnv(t, jwtassert.NewCache(srv.Client(), true))
	ctx := context.Background()
	if err := e.st.Clients().Create(ctx, oauth.Client{
		ID: "client-2", AuthMethod: MethodPost, SecretHash: hashSecret(t, "secret"),
		GrantTypes: []string{GrantJWTBearer}, Scopes: []string{"read"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Users().Create(ctx, oauth.User{ID: "user-1", Username: "user-1", Scopes: []string{"read"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.TrustedIssuers().Put(ctx, oauth.TrustedIssuer{
		ID: "issuer-2", Issuer: "https://issuer.example", JWKSURI: srv.URL + "/jwks",
		AllowedClientIDs: []string{"someone-else"}, SubjectMapping: "sub", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	assertion := sign(t, key, "issuer-key", map[string]any{
		"iss": "https://issuer.example", "sub": "user-1", "aud": "https://as.example/oauth/token",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "jti": "grant-jti-2",
	})
	_, err := e.svc.Token(ctx, "", params(t, map[string]string{
		"grant_type": GrantJWTBearer, "assertion": assertion, "scope": "read",
		"client_id": "client-2", "client_secret": "secret",
	}))
	if code := oauthCode(err); code != "invalid_grant" {
		t.Fatalf("unallowed client code = %q, err = %v", code, err)
	}
}
