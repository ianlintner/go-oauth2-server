package server

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

func TestOAuthFailureLogsOnlyRoute(t *testing.T) {
	for _, tc := range []struct{ pattern, want string }{
		{"/oauth/{endpoint}", "/oauth/{endpoint}"},
		{"", "unmatched"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			var log bytes.Buffer
			h := newOAuthHandlers(Deps{Logger: slog.New(slog.NewTextHandler(&log, nil))})
			r := httptest.NewRequest("GET", "/oauth/private%0D%0Aforged%0Aline?token=secret", nil)
			r.Pattern = tc.pattern
			h.fail(httptest.NewRecorder(), r, oauth.ServerError(errors.New("backend unavailable")))

			got := log.String()
			if !strings.Contains(got, "oauth request failed") || !strings.Contains(got, "route="+tc.want) || !strings.Contains(got, "backend unavailable") {
				t.Errorf("missing failure context: %q", got)
			}
			if strings.Contains(got, "private") || strings.Contains(got, "forged") || strings.Contains(got, "secret") || strings.Count(got, "\n") != 1 {
				t.Errorf("request data in log: %q", got)
			}
		})
	}
}

type wireClock struct{}

func (wireClock) Now() time.Time { return time.Unix(1_700_000_000, 0) }

func TestTokenResponseWireBytes(t *testing.T) {
	store, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	rnd := oauth.CryptoRandom{}
	hash, err := secret.Hash(rnd, "test-only-secret")
	if err != nil {
		t.Fatal(err)
	}
	client := oauth.Client{ID: "wire", SecretHash: hash, AuthMethod: "client_secret_basic"}
	if err := store.Clients().Create(t.Context(), client); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := jwt.NewKeySet(key)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://issuer.example"
	tokens, err := token.New(token.Config{
		Issuer: issuer, Store: store, Clock: wireClock{}, Random: rnd, Keys: keys,
		Signer:              jwt.NewSigner(keys, jwt.WithType(token.AccessTokenType)),
		Verifier:            jwt.NewVerifier(keys, jwt.WithRequiredType(token.AccessTokenType)),
		IntrospectionSigner: jwt.NewSigner(keys, jwt.WithType(token.IntrospectionTokenType)),
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authcode.New(authcode.Config{Store: store, Clock: wireClock{}, Random: rnd, Tokens: tokens})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.New([]byte("0123456789abcdef0123456789abcdef"), wireClock{}, true, store.Sessions())
	if err != nil {
		t.Fatal(err)
	}
	h := New(Deps{Service: svc, Sessions: sessions, Tokens: tokens, Issuer: issuer})
	check := func(r *http.Request, want []byte, media, cache string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		res := w.Result()
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != media || res.Header.Get("Cache-Control") != cache {
			t.Errorf("%s: status %d headers %v", r.URL.Path, res.StatusCode, res.Header)
		}
		if !bytes.Equal(w.Body.Bytes(), want) || bytes.HasSuffix(w.Body.Bytes(), []byte("\n")) {
			t.Errorf("%s: body differs from exact service bytes", r.URL.Path)
		}
	}
	jwks, err := tokens.JWKS()
	if err != nil {
		t.Fatal(err)
	}
	check(httptest.NewRequest("GET", "/.well-known/jwks.json", nil), jwks, "application/json", "public, max-age=300")

	// A fixed iat and the same RS256 key make the compact response deterministic.
	want, err := tokens.IntrospectJWT(t.Context(), client.ID, map[string]any{"active": false})
	if err != nil {
		t.Fatal(err)
	}
	const media = "application/token-introspection+jwt"
	r := httptest.NewRequest("POST", "/oauth/introspect", strings.NewReader("token=unknown"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept", media)
	r.SetBasicAuth(client.ID, "test-only-secret")
	check(r, []byte(want), media, "no-store")
}
