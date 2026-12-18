package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// publishedJWKS returns the live JWKS (RFC 7517) so a test verifies a
// JWT-secured introspection response against the endpoint's own key set.
func publishedJWKS(t *testing.T, e *tokenEnv) jose.JSONWebKeySet {
	t.Helper()
	rec := e.get("/.well-known/jwks.json")
	if rec.Code != http.StatusOK {
		t.Fatalf("jwks = %d %q", rec.Code, rec.Body.String())
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil {
		t.Fatalf("jwks parse: %v", err)
	}
	if len(set.Keys) == 0 {
		t.Fatal("jwks has no keys")
	}
	return set
}

// verifyIntrospectionJWS parses a compact JWS, checks its JOSE header, and
// verifies the signature against the published JWKS, returning the claims.
func verifyIntrospectionJWS(t *testing.T, raw string, set jose.JSONWebKeySet) map[string]any {
	t.Helper()
	obj, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatalf("parse compact JWS: %v (%q)", err, raw)
	}
	hdr := obj.Signatures[0].Header
	if hdr.Algorithm != string(jose.RS256) {
		t.Fatalf("alg = %q, want RS256", hdr.Algorithm)
	}
	if typ, _ := hdr.ExtraHeaders[jose.HeaderType].(string); typ != token.IntrospectionTokenType {
		t.Fatalf("typ = %q, want %q", typ, token.IntrospectionTokenType)
	}
	if hdr.KeyID == "" {
		t.Fatal("kid header is empty")
	}
	var key *jose.JSONWebKey
	for i := range set.Keys {
		if set.Keys[i].KeyID == hdr.KeyID {
			key = &set.Keys[i]
			break
		}
	}
	if key == nil {
		t.Fatalf("kid %q not in published JWKS", hdr.KeyID)
	}
	payload, err := obj.Verify(key.Key)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("claims parse: %v", err)
	}
	return claims
}

// assertTopLevelClaimsOnly checks claims carry exactly iss, aud, iat and
// token_introspection (aud == wantAud) and nothing else above them.
func assertTopLevelClaimsOnly(t *testing.T, claims map[string]any, wantAud string) map[string]any {
	t.Helper()
	allowed := map[string]bool{"iss": true, "aud": true, "iat": true, "token_introspection": true}
	for k := range claims {
		if !allowed[k] {
			t.Fatalf("unexpected top-level claim %q (claims = %v)", k, claims)
		}
	}
	for _, k := range []string{"iss", "aud", "iat", "token_introspection"} {
		if _, ok := claims[k]; !ok {
			t.Fatalf("missing top-level claim %q (claims = %v)", k, claims)
		}
	}
	if claims["iss"] != issuer {
		t.Fatalf("iss = %v, want %q", claims["iss"], issuer)
	}
	if claims["aud"] != wantAud {
		t.Fatalf("aud = %v, want %q", claims["aud"], wantAud)
	}
	if _, ok := claims["iat"].(float64); !ok {
		t.Fatalf("iat = %v, want number", claims["iat"])
	}
	ti, ok := claims["token_introspection"].(map[string]any)
	if !ok {
		t.Fatalf("token_introspection = %v, want object", claims["token_introspection"])
	}
	if _, ok := ti["active"]; !ok {
		t.Fatalf("token_introspection missing active: %v", ti)
	}
	return ti
}

func introspectJWT(t *testing.T, e *tokenEnv, clientID, secret, tv string) (map[string]any, map[string]any, *httptest.ResponseRecorder) {
	t.Helper()
	rec := e.postForm("/oauth/introspect", "token="+tv, basic(clientID, secret),
		header("Accept", "application/token-introspection+jwt"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	claims := verifyIntrospectionJWS(t, rec.Body.String(), publishedJWKS(t, e))
	ti := assertTopLevelClaimsOnly(t, claims, clientID)
	return claims, ti, rec
}

func TestIntrospectJWTActiveToken(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")
	_, ti, rec := introspectJWT(t, e, "client-a", "test-only-secret", at.Value)
	if ct := rec.Header().Get("Content-Type"); ct != "application/token-introspection+jwt" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if ti["active"] != true || ti["client_id"] != "client-a" || ti["sub"] != "user-1" || ti["scope"] != "read write" {
		t.Fatalf("token_introspection = %v", ti)
	}
}

func TestIntrospectJWTHidesAnotherClientsToken(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")
	_, ti, _ := introspectJWT(t, e, "client-b", "other-test-secret", at.Value)
	if len(ti) != 1 || ti["active"] != false {
		t.Fatalf("token_introspection = %v, want only active:false", ti)
	}
}

func TestIntrospectJWTInactiveTokens(t *testing.T) {
	e := newTokenEnv(t)

	// Unknown token.
	_, ti, _ := introspectJWT(t, e, "client-a", "test-only-secret", "not-a-real-token")
	if len(ti) != 1 || ti["active"] != false {
		t.Fatalf("unknown: token_introspection = %v", ti)
	}

	// Revoked token.
	at := e.issueAccessToken(t, "client-a", "user-1")
	rev := e.postForm("/oauth/revoke", "token="+at.Value, basic("client-a", "test-only-secret"))
	if rev.Code != http.StatusOK {
		t.Fatalf("revoke = %d %q", rev.Code, rev.Body.String())
	}
	_, ti, _ = introspectJWT(t, e, "client-a", "test-only-secret", at.Value)
	if len(ti) != 1 || ti["active"] != false {
		t.Fatalf("revoked: token_introspection = %v", ti)
	}
}

func TestIntrospectAcceptNegotiationMatrix(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")

	cases := []struct {
		accept string
		want   string // "jwt" or "json"
	}{
		{"application/token-introspection+jwt", "jwt"},
		{"application/json", "json"},
		{"", "json"},              // no Accept
		{"*/*", "json"},           // wildcard never selects JWT
		{"application/*", "json"}, // application wildcard never selects JWT
		{"application/token-introspection+jwt;q=0, application/json", "json"},
		{"application/json;q=0.5, application/token-introspection+jwt;q=0.9", "jwt"},
		{"application/json;q=0.9, application/token-introspection+jwt;q=0.5", "json"},
		{"application/json;q=0.9, application/token-introspection+jwt", "jwt"},
		{"application/token-introspection+jwt;q=0", "json"},
	}
	for _, c := range cases {
		var rec *httptest.ResponseRecorder
		if c.accept == "" {
			rec = e.postForm("/oauth/introspect", "token="+at.Value, basic("client-a", "test-only-secret"))
		} else {
			rec = e.postForm("/oauth/introspect", "token="+at.Value, basic("client-a", "test-only-secret"), header("Accept", c.accept))
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("accept %q: status = %d %q", c.accept, rec.Code, rec.Body.String())
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("accept %q: Cache-Control = %q", c.accept, cc)
		}
		got := rec.Header().Get("Content-Type")
		switch c.want {
		case "jwt":
			if got != "application/token-introspection+jwt" {
				t.Fatalf("accept %q: Content-Type = %q, want JWT", c.accept, got)
			}
			ti := assertTopLevelClaimsOnly(t,
				verifyIntrospectionJWS(t, rec.Body.String(), publishedJWKS(t, e)), "client-a")
			if ti["active"] != true {
				t.Fatalf("accept %q: not active", c.accept)
			}
		case "json":
			if !strings.HasPrefix(got, "application/json") {
				t.Fatalf("accept %q: Content-Type = %q, want JSON", c.accept, got)
			}
			if body := introspectBodyVal(t, rec); body["active"] != true {
				t.Fatalf("accept %q: not active: %v", c.accept, body)
			}
		}
	}
}

func TestIntrospectJWTUnauthenticatedSplit(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")

	// Plain JSON introspection: bad secret keeps 401 invalid_client + challenge.
	rec := e.postForm("/oauth/introspect", "token="+at.Value, basic("client-a", "wrong"))
	if rec.Code != http.StatusUnauthorized || jsonBody(t, rec)["error"] != "invalid_client" {
		t.Fatalf("JSON bad secret: %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("JSON bad secret: missing WWW-Authenticate")
	}

	// JWT introspection: bad secret flips to 400 invalid_client, no challenge.
	rec = e.postForm("/oauth/introspect", "token="+at.Value,
		basic("client-a", "wrong"), header("Accept", "application/token-introspection+jwt"))
	if rec.Code != http.StatusBadRequest || jsonBody(t, rec)["error"] != "invalid_client" {
		t.Fatalf("JWT bad secret: %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("JWT bad secret: unexpected WWW-Authenticate %q", rec.Header().Get("WWW-Authenticate"))
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("JWT bad secret Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("JWT bad secret Cache-Control = %q", cc)
	}

	// Public client identification over JWT introspection: 400, not 401.
	rec = e.postForm("/oauth/introspect", "token="+at.Value+"&client_id=client-public",
		header("Accept", "application/token-introspection+jwt"))
	if rec.Code != http.StatusBadRequest || jsonBody(t, rec)["error"] != "invalid_client" {
		t.Fatalf("JWT public client: %d %q", rec.Code, rec.Body.String())
	}

	// Missing credentials over plain introspection: still 401/400, unchanged.
	rec = e.postForm("/oauth/introspect", "token="+at.Value)
	if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusBadRequest {
		t.Fatalf("plain missing creds: %d %q", rec.Code, rec.Body.String())
	}
}

func TestIntrospectJWTClientCredentialsScopePreserved(t *testing.T) {
	e := newTokenEnv(t)

	// A client_credentials token with omitted scope keeps scope: "" in both the
	// plain JSON body and the signed token_introspection payload.
	at := e.issueAccessTokenScope(t, "client-cc", "client-cc", "")
	rec := e.postForm("/oauth/introspect", "token="+at.Value, basic("client-cc", "test-only-secret"))
	if body := introspectBodyVal(t, rec); body["scope"] != "" {
		t.Fatalf("JSON scope = %v, want %q", body["scope"], "")
	}
	_, ti, _ := introspectJWT(t, e, "client-cc", "test-only-secret", at.Value)
	if s, present := ti["scope"]; !present || s != "" {
		t.Fatalf("JWT token_introspection.scope = %v (present=%v), want present empty string", s, present)
	}

	// An explicit scope=read survives in the signed payload.
	at2 := e.issueAccessTokenScope(t, "client-cc", "client-cc", "read")
	_, ti, _ = introspectJWT(t, e, "client-cc", "test-only-secret", at2.Value)
	if ti["scope"] != "read" {
		t.Fatalf("JWT token_introspection.scope = %v, want read", ti["scope"])
	}
}
