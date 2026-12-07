package jwtassert

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// signHMAC builds a compact JWS signed with a symmetric algorithm, as an RFC
// 7523 client_secret_jwt client would. It is built by hand rather than with
// go-jose's signer because go-jose refuses secrets shorter than the hash
// output, while the reference keys HMACs with the secret as issued.
func signHMAC(t *testing.T, alg jose.SignatureAlgorithm, secret []byte, claims map[string]any) string {
	t.Helper()
	var newHash func() hash.Hash
	switch alg {
	case jose.HS256:
		newHash = sha256.New
	case jose.HS384:
		newHash = sha512.New384
	case jose.HS512:
		newHash = sha512.New
	default:
		t.Fatalf("unsupported test algorithm %q", alg)
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"alg":%q,"typ":"JWT"}`, alg)))
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(newHash, secret)
	mac.Write([]byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func hmacClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": "client-1", "sub": "client-1", "aud": "https://as.example/token",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "jti": "assertion-1",
	}
}

func TestVerifyHMACCeptsValidAssertion(t *testing.T) {
	now := time.Now()
	token := signHMAC(t, jose.HS256, []byte("client-secret"), hmacClaims(now))
	res, err := VerifyHMAC(token, []byte("client-secret"), []jose.SignatureAlgorithm{jose.HS256}, now)
	if err != nil {
		t.Fatalf("VerifyHMAC: %v", err)
	}
	if sub, _ := StringClaim(res.Claims, "sub"); sub != "client-1" {
		t.Fatalf("sub = %q", sub)
	}
	if res.Header.Algorithm != string(jose.HS256) {
		t.Fatalf("alg = %q", res.Header.Algorithm)
	}
}

func TestVerifyHMACRejectsWrongSecret(t *testing.T) {
	now := time.Now()
	token := signHMAC(t, jose.HS256, []byte("client-secret"), hmacClaims(now))
	if _, err := VerifyHMAC(token, []byte("wrong-secret"), []jose.SignatureAlgorithm{jose.HS256}, now); err == nil {
		t.Fatal("VerifyHMAC accepted an assertion signed with a different secret")
	}
}

func TestVerifyHMACRejectsUnsignedAssertion(t *testing.T) {
	now := time.Now()
	// alg: none compact JWS with an empty third part (RFC 7515 §6), built at
	// runtime so no token-shaped literal sits in the source tree.
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	claims, err := json.Marshal(hmacClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	token := header + "." + base64.RawURLEncoding.EncodeToString(claims) + "."
	if _, err := VerifyHMAC(token, []byte("client-secret"), []jose.SignatureAlgorithm{jose.HS256}, now); err == nil {
		t.Fatal("VerifyHMAC accepted an unsigned (alg: none) assertion")
	}
}

func TestVerifyHMACRejectsMissingRequiredClaim(t *testing.T) {
	now := time.Now()
	claims := hmacClaims(now)
	delete(claims, "jti")
	token := signHMAC(t, jose.HS256, []byte("client-secret"), claims)
	_, err := VerifyHMAC(token, []byte("client-secret"), []jose.SignatureAlgorithm{jose.HS256}, now)
	if oe := oauth.AsError(err); oe == nil || oe.Code != oauth.CodeInvalidGrant {
		t.Fatalf("err = %v, want invalid_grant", err)
	}
}
