package server_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// HTTP-level coverage for RFC 7523 §2.2 client_secret_jwt authentication.
// The pinned contract has no stable scenario for this method, so no profile
// claim is added; expected future scenario IDs: client-secret-jwt/basic,
// client-secret-jwt/replay, client-secret-jwt/algorithm, client-secret-jwt/claims.

const (
	csjwtClientID = "csjwt-client"
	csjwtSecret   = "shared-secret-for-client-jwt"
)

// signCompact builds a compact JWS by hand: go-jose's signer refuses secrets
// shorter than the hash output while RFC 7523 keys with the issued secret.
func signCompact(t *testing.T, alg string, secret []byte, claims map[string]any) string {
	t.Helper()
	var newHash func() hash.Hash
	switch alg {
	case string(jose.HS256):
		newHash = sha256.New
	case string(jose.HS384):
		newHash = sha512.New384
	case string(jose.HS512):
		newHash = sha512.New
	case string(jose.RS256):
		newHash = sha256.New // only used to produce an opaque bogus signature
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

func csjwtClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": csjwtClientID, "sub": csjwtClientID, "aud": issuer + "/oauth/token",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"jti": fmt.Sprintf("csjwt-%d", now.UnixNano()),
	}
}

func newCSJWTEnv(t *testing.T) *tokenEnv {
	t.Helper()
	e := newTokenEnv(t)
	client := oauth.Client{
		ID: csjwtClientID, AuthMethod: oauth.MethodClientSecretJWT,
		ClientSecretJWT: csjwtSecret,
		GrantTypes:      []string{"client_credentials"}, Scopes: []string{"read"},
	}
	if err := e.store.Clients().Create(context.Background(), client); err != nil {
		t.Fatal(err)
	}
	return e
}

func csjwtForm(assertion string) url.Values {
	return url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {csjwtClientID},
		"client_assertion_type": {assertionTypeJWT},
		"client_assertion":      {assertion},
	}
}

func csjwtPost(t *testing.T, e *tokenEnv, v url.Values, opts ...reqOpt) (int, map[string]any) {
	t.Helper()
	rec := e.postForm("/oauth/token", v.Encode(), opts...)
	return rec.Code, jsonBody(t, rec)
}

func TestHTTPClientSecretJWTAcceptsSymmetricAlgorithms(t *testing.T) {
	for _, alg := range []string{string(jose.HS256), string(jose.HS384), string(jose.HS512)} {
		t.Run(alg, func(t *testing.T) {
			e := newCSJWTEnv(t)
			now := e.clock.Now()
			claims := csjwtClaims(now)
			claims["jti"] = alg + "-jti"
			assertion := signCompact(t, alg, []byte(csjwtSecret), claims)
			status, body := csjwtPost(t, e, csjwtForm(assertion))
			if status != http.StatusOK {
				t.Fatalf("%s = %d %v", alg, status, body)
			}
			if _, ok := body["access_token"].(string); !ok {
				t.Fatalf("no access_token: %v", body)
			}
		})
	}
}

func TestHTTPClientSecretJWTRejectsBadSignatureAndAlgorithms(t *testing.T) {
	tests := []struct {
		name      string
		assertion func(t *testing.T, now time.Time) string
	}{
		{"wrong secret", func(t *testing.T, now time.Time) string {
			return signCompact(t, string(jose.HS256), []byte("not-the-secret"), csjwtClaims(now))
		}},
		{"asymmetric algorithm", func(t *testing.T, now time.Time) string {
			return signCompact(t, string(jose.RS256), []byte(csjwtSecret), csjwtClaims(now))
		}},
		{"alg none", func(t *testing.T, now time.Time) string {
			claims := csjwtClaims(now)
			payload, _ := json.Marshal(claims)
			header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
			return header + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newCSJWTEnv(t)
			status, body := csjwtPost(t, e, csjwtForm(tc.assertion(t, e.clock.Now())))
			if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
				t.Fatalf("%s = %d %v, want 401 invalid_client", tc.name, status, body)
			}
		})
	}
}

func TestHTTPClientSecretJWTEnforcesClaims(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any, time.Time)
	}{
		{"iss mismatch", func(c map[string]any, _ time.Time) { c["iss"] = "someone-else" }},
		{"sub mismatch", func(c map[string]any, _ time.Time) { c["sub"] = "someone-else" }},
		{"aud mismatch", func(c map[string]any, _ time.Time) { c["aud"] = "https://elsewhere.example/token" }},
		{"expired", func(c map[string]any, now time.Time) { c["exp"] = now.Add(-time.Hour).Unix() }},
		{"missing jti", func(c map[string]any, _ time.Time) { delete(c, "jti") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newCSJWTEnv(t)
			now := e.clock.Now()
			claims := csjwtClaims(now)
			tc.mutate(claims, now)
			assertion := signCompact(t, string(jose.HS256), []byte(csjwtSecret), claims)
			status, body := csjwtPost(t, e, csjwtForm(assertion))
			if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
				t.Fatalf("%s = %d %v, want 401 invalid_client", tc.name, status, body)
			}
		})
	}
}

func TestHTTPClientSecretJWTAssertionIsSingleUse(t *testing.T) {
	e := newCSJWTEnv(t)
	claims := csjwtClaims(e.clock.Now())
	claims["jti"] = "once-only-jti"
	assertion := signCompact(t, string(jose.HS256), []byte(csjwtSecret), claims)
	v := csjwtForm(assertion)
	if status, body := csjwtPost(t, e, v); status != http.StatusOK {
		t.Fatalf("first use = %d %v", status, body)
	}
	if status, body := csjwtPost(t, e, v); status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("replay = %d %v, want 401 invalid_client", status, body)
	}
}

func TestHTTPClientSecretJWTAssertionTypeRules(t *testing.T) {
	e := newCSJWTEnv(t)
	assertion := signCompact(t, string(jose.HS256), []byte(csjwtSecret), csjwtClaims(e.clock.Now()))
	tests := []struct {
		name string
		edit func(url.Values)
		want int
	}{
		{"missing type", func(v url.Values) { v.Del("client_assertion_type") }, http.StatusUnauthorized},
		{"unsupported type", func(v url.Values) { v.Set("client_assertion_type", "urn:example:other") }, http.StatusUnauthorized},
		{"missing assertion", func(v url.Values) { v.Del("client_assertion") }, http.StatusUnauthorized},
		{"with client secret", func(v url.Values) { v.Set("client_secret", "whatever") }, http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := csjwtForm(assertion)
			tc.edit(v)
			status, body := csjwtPost(t, e, v)
			if status != tc.want {
				t.Fatalf("%s = %d %v, want %d", tc.name, status, body, tc.want)
			}
			wantErr := "invalid_client"
			if tc.want == http.StatusBadRequest {
				wantErr = "invalid_request"
			}
			if body["error"] != wantErr {
				t.Fatalf("%s error = %v, want %s", tc.name, body["error"], wantErr)
			}
		})
	}
}

func TestHTTPClientSecretJWTRejectsBasicHeader(t *testing.T) {
	e := newCSJWTEnv(t)
	assertion := signCompact(t, string(jose.HS256), []byte(csjwtSecret), csjwtClaims(e.clock.Now()))
	status, body := csjwtPost(t, e, csjwtForm(assertion), basic(csjwtClientID, csjwtSecret))
	if status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("basic + assertion = %d %v, want 400 invalid_request", status, body)
	}
}

// RFC 9126 §2: client_secret_jwt assertions targeting the PAR endpoint are
// accepted at /oauth/par only; token-lifecycle endpoints keep the narrower
// issuer/token-endpoint audience rule.
func TestHTTPClientSecretJWTPARAudienceIsolation(t *testing.T) {
	e := newTokenEnv(t)
	ctx := context.Background()
	if err := e.store.Clients().Create(ctx, oauth.Client{
		ID: "csjwt-par", AuthMethod: oauth.MethodClientSecretJWT,
		ClientSecretJWT: csjwtSecret,
		GrantTypes:      []string{"authorization_code", "client_credentials"},
		RedirectURIs:    []string{callback}, Scopes: []string{"read"},
	}); err != nil {
		t.Fatal(err)
	}
	var seq int
	assertion := func(aud string) string {
		seq++
		claims := csjwtClaims(e.clock.Now())
		claims["iss"] = "csjwt-par"
		claims["sub"] = "csjwt-par"
		claims["aud"] = aud
		claims["jti"] = fmt.Sprintf("csjwt-par-aud-%d", seq)
		return signCompact(t, string(jose.HS256), []byte(csjwtSecret), claims)
	}
	postForm := func(path string, v url.Values) (int, map[string]any) {
		rec := e.postForm(path, v.Encode())
		return rec.Code, jsonBody(t, rec)
	}
	postStatus := func(path string, v url.Values) int {
		rec := e.postForm(path, v.Encode())
		return rec.Code
	}
	authForm := func(aud string) url.Values {
		return url.Values{
			"client_id":             {"csjwt-par"},
			"client_assertion_type": {assertionTypeJWT},
			"client_assertion":      {assertion(aud)},
		}
	}
	parForm := func(aud string) url.Values {
		v := authForm(aud)
		v.Set("response_type", "code")
		v.Set("redirect_uri", callback)
		v.Set("scope", "read")
		v.Set("state", "csjwt-par-aud")
		v.Set("code_challenge", challenge)
		v.Set("code_challenge_method", "S256")
		return v
	}
	if status, body := postForm("/oauth/par", parForm(issuer+"/oauth/par")); status != http.StatusCreated {
		t.Fatalf("PAR with PAR aud = %d %v, want 201", status, body)
	}
	if status, body := postForm("/oauth/par", parForm("")); status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("PAR with empty aud = %d %v, want 401 invalid_client", status, body)
	}
	for _, path := range []string{"/oauth/token", "/oauth/introspect", "/oauth/revoke"} {
		v := authForm(issuer + "/oauth/par")
		if path == "/oauth/token" {
			v.Set("grant_type", "client_credentials")
			v.Set("scope", "read")
		} else {
			v.Set("token", "opaque-token-for-auth-check")
		}
		if status, body := postForm(path, v); status != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("%s with PAR aud = %d %v, want 401 invalid_client", path, status, body)
		}
	}
	for _, path := range []string{"/oauth/introspect", "/oauth/revoke"} {
		v := authForm(issuer + "/oauth/token")
		v.Set("token", "opaque-token-for-auth-check")
		if status := postStatus(path, v); status != http.StatusOK {
			t.Fatalf("%s with token aud = %d, want 200", path, status)
		}
	}
}

func TestHTTPClientSecretJWTDiscovery(t *testing.T) {
	e := newTokenEnv(t)
	methods := map[any]bool{}
	for _, m := range jsonBody(t, e.get("/.well-known/openid-configuration"))["token_endpoint_auth_methods_supported"].([]any) {
		methods[m] = true
	}
	if !methods["client_secret_jwt"] {
		t.Fatalf("client_secret_jwt not advertised: %v", methods)
	}
}
