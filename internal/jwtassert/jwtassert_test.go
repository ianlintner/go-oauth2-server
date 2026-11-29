package jwtassert

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

func signJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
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

func TestVerifyAcceptsSignedJWTFromInlineJWKS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token := signJWT(t, key, "key-1", map[string]any{
		"iss": "https://issuer.example", "sub": "agent-1", "aud": "https://as.example/token",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "jti": "abc",
	})
	verified, err := Verify(context.Background(), token, StaticSource(publicJWKS(t, key, "key-1")), []jose.SignatureAlgorithm{jose.RS256}, now)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if sub, _ := StringClaim(verified.Claims, "sub"); sub != "agent-1" {
		t.Fatalf("sub = %q", sub)
	}
}

func TestVerifyRejectsExpiredAssertion(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token := signJWT(t, key, "key-1", map[string]any{
		"iss": "https://issuer.example", "sub": "a", "aud": "https://as.example/token",
		"exp": now.Add(-time.Minute).Unix(), "iat": now.Add(-2 * time.Minute).Unix(), "jti": "abc",
	})
	if _, err := Verify(context.Background(), token, StaticSource(publicJWKS(t, key, "key-1")), []jose.SignatureAlgorithm{jose.RS256}, now); oauth.AsError(err) == nil || oauth.AsError(err).Code != oauth.CodeInvalidGrant {
		t.Fatalf("expired assertion error = %v", err)
	}
}

func TestVerifyRejectsUnknownKID(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token := signJWT(t, key, "key-other", map[string]any{
		"iss": "https://issuer.example", "sub": "a", "aud": "https://as.example/token",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "jti": "abc",
	})
	if _, err := Verify(context.Background(), token, StaticSource(publicJWKS(t, key, "key-1")), []jose.SignatureAlgorithm{jose.RS256}, now); err == nil {
		t.Fatal("unknown kid accepted")
	}
}

func TestValidateJWKSRejectsPrivateMaterial(t *testing.T) {
	for _, raw := range []string{
		`{"keys":[{"kty":"oct","k":"secret","kid":"k"}]}`,
		`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","d":"private","kid":"k"}]}`,
		`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","oth":[{"kty":"RSA","d":"private"}],"kid":"k"}]}`,
	} {
		if _, err := ValidateJWKS(raw); err == nil {
			t.Fatalf("accepted private JWK: %s", raw)
		}
	}
}

func TestFetchCachesJWKSAndRejectsInsecureURI(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "max-age=600")
		_, _ = w.Write([]byte(publicJWKS(t, key, "key-1")))
	}))
	defer srv.Close()
	cache := NewCache(srv.Client(), true) // loopback allowed for this test only
	ctx := context.Background()
	for range 2 {
		if _, err := cache.Fetch(ctx, srv.URL+"/jwks"); err != nil {
			t.Fatalf("Fetch: %v", err)
		}
	}
	if hits != 1 {
		t.Fatalf("JWKS endpoint hits = %d, want 1 (TTL cache)", hits)
	}
	if _, err := cache.Fetch(ctx, "http://127.0.0.1/jwks"); err == nil {
		t.Fatal("accepted non-HTTPS JWKS URI")
	}
	strict := NewCache(srv.Client(), false)
	if _, err := strict.Fetch(ctx, srv.URL+"/jwks"); err == nil {
		t.Fatal("accepted loopback JWKS URI without the test-only flag")
	}
}

func TestDialContextRejectsWhenAnyResolvedAddressIsNonPublic(t *testing.T) {
	cache := NewCache(nil, false)
	cache.lookupIP = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("192.0.2.10")}, // public from Go's perspective (TEST-NET-1)
			{IP: net.ParseIP("10.0.0.5")},   // RFC 1918 private
		}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	conn, err := cache.dialContext()(ctx, "tcp", "issuer.example:443")
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("dialled a host whose DNS answer included a private address")
	}
	if !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("error = %q, want the non-public-address rejection", err)
	}
}
