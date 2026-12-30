package server_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/dpop"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// tokenEnv is a handlerEnv with the token-lifecycle service wired, so the
// introspection, revocation and JWKS endpoints actually serve.
type tokenEnv struct {
	*handlerEnv
	tokens *token.Service
	svc    *authcode.Service
}

func newTokenEnv(t *testing.T) *tokenEnv {
	return newTokenEnvWithReplay(t, func(clk oauth.Clock) dpop.ReplayStore { return dpop.NewMemoryReplayStore(clk, 1000) })
}

// newTokenEnvWithReplay is newTokenEnv with a caller-chosen DPoP replay store.
func newTokenEnvWithReplay(t *testing.T, replay func(oauth.Clock) dpop.ReplayStore) *tokenEnv {
	return newTokenEnvFull(t, nil, replay)
}

// newTokenEnvWrapped is newTokenEnv with the store the services see optionally
// wrapped (to inject a hook at a precise point); the env's own store stays
// the raw one.
func newTokenEnvWrapped(t *testing.T, wrap func(oauth.Store) oauth.Store) *tokenEnv {
	return newTokenEnvFull(t, wrap, func(clk oauth.Clock) dpop.ReplayStore { return dpop.NewMemoryReplayStore(clk, 1000) })
}

func newTokenEnvFull(t *testing.T, wrap func(oauth.Store) oauth.Store, replay func(oauth.Clock) dpop.ReplayStore) *tokenEnv {
	t.Helper()
	return newTokenEnvDepsWithWrap(t, wrap, replay, nil)
}

// newTokenEnvDeps is newTokenEnvWithReplay with a hook to adjust the router's
// Deps; the hook receives the env clock so it can build clock-driven parts.
func newTokenEnvDeps(t *testing.T, replay func(oauth.Clock) dpop.ReplayStore, tweak func(oauth.Clock, *server.Deps)) *tokenEnv {
	return newTokenEnvDepsWithWrap(t, nil, replay, tweak)
}

// newTokenEnvDepsWithWrap is the shared builder: wrap optionally replaces the
// store the token/authcode services see, and tweak adjusts the router Deps.
func newTokenEnvDepsWithWrap(t *testing.T, wrap func(oauth.Store) oauth.Store, replay func(oauth.Clock) dpop.ReplayStore, tweak func(oauth.Clock, *server.Deps)) *tokenEnv {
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
	clients := []oauth.Client{
		{ID: "client-a", SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic", RedirectURIs: []string{callback}, GrantTypes: []string{"authorization_code"}},
		{ID: "client-b", SecretHash: hash("other-test-secret"), AuthMethod: "client_secret_basic", RedirectURIs: []string{callback}, GrantTypes: []string{"authorization_code"}},
		{ID: "client-public", Public: true, AuthMethod: "none", RedirectURIs: []string{callback}, GrantTypes: []string{"authorization_code"}},
		{ID: "client-rt", SecretHash: hash("rt-test-secret"), AuthMethod: "client_secret_basic", RedirectURIs: []string{callback}, GrantTypes: []string{"authorization_code", "refresh_token"}},
		{ID: "client-cc", SecretHash: hash("test-only-secret"), AuthMethod: "client_secret_basic", GrantTypes: []string{"client_credentials"}},
		{ID: "client-public-cc", Public: true, AuthMethod: "none", GrantTypes: []string{"client_credentials"}},
	}
	for _, c := range clients {
		if err := st.Clients().Create(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	clk := &hClock{t: time.Unix(1_700_000_000, 0).UTC()}
	var svcStore oauth.Store = st
	if wrap != nil {
		svcStore = wrap(st)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := jwt.NewKeySet(key)
	if err != nil {
		t.Fatal(err)
	}
	signer := jwt.NewSigner(ks, jwt.WithType(token.AccessTokenType))
	verifier := jwt.NewVerifier(ks, jwt.WithRequiredType(token.AccessTokenType))
	tokens, err := token.New(token.Config{
		Issuer:              issuer,
		Signer:              signer,
		Verifier:            verifier,
		Keys:                ks,
		IntrospectionSigner: jwt.NewSigner(ks, jwt.WithType(token.IntrospectionTokenType)),
		Store:               svcStore,
		Clock:               clk,
		Random:              rnd,
	})
	if err != nil {
		t.Fatal(err)
	}

	svc, err := authcode.New(authcode.Config{
		Store: svcStore, Clock: clk, Random: rnd, Tokens: tokens,
		Issuer: issuer, TokenEndpoint: issuer + "/oauth/token", JWKSCache: jwtassert.NewCache(nil, false),
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := session.New([]byte("0123456789abcdef0123456789abcdef"), clk, true, st.Sessions())
	if err != nil {
		t.Fatal(err)
	}
	proofs := dpop.NewVerifier(dpop.Config{Clock: clk, Replay: replay(clk)})
	deps := server.Deps{Service: svc, Sessions: sess, Issuer: issuer, Conformance: true,
		Tokens: tokens, DPoP: proofs, RegistrationEnabled: true, RegistrationScopes: []string{"openid", "read"}}
	if tweak != nil {
		tweak(clk, &deps)
	}
	h := server.New(deps)
	env := &handlerEnv{h: h, store: st, clock: clk}
	return &tokenEnv{handlerEnv: env, tokens: tokens, svc: svc}
}

// issueAccessToken mints a real access token for the given client, so tests
// can exercise introspection and revocation against a persisted JWT.
func (e *tokenEnv) issueAccessToken(t *testing.T, clientID, subject string) token.AccessToken {
	t.Helper()
	return e.issueAccessTokenScope(t, clientID, subject, "read write")
}

func (e *tokenEnv) issueAccessTokenScope(t *testing.T, clientID, subject, scope string) token.AccessToken {
	t.Helper()
	at, err := e.tokens.Issue(context.Background(), token.IssueParams{ClientID: clientID, Subject: subject, Scope: scope, Audience: []string{issuer}})
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func introspectBodyVal(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	return jsonBody(t, rec)
}

// ---- GET /.well-known/jwks.json ----

func TestJWKSPublishesTheSigningKey(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.get("/.well-known/jwks.json")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q", ct)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Use string `json:"use"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("JWKS is not valid JSON: %v", err)
	}
	if len(doc.Keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(doc.Keys))
	}
	k := doc.Keys[0]
	if k.Kty != "RSA" || k.Kid == "" || k.Alg != "RS256" || k.Use != "sig" {
		t.Fatalf("key = %+v", k)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
		t.Fatalf("Cache-Control = %q, want public, max-age=300", cc)
	}
}

// The public JWKS carries a cacheable directive; every other OAuth endpoint
// (token, authorize, discovery, introspect) and error response must not be
// cached.
func TestJWKSCacheControlWhileOtherEndpointsAreNoStore(t *testing.T) {
	e := newTokenEnv(t)
	if rec := e.get("/.well-known/jwks.json"); rec.Header().Get("Cache-Control") != "public, max-age=300" {
		t.Fatalf("jwks Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	noStore := func(name string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("%s Cache-Control = %q, want no-store", name, cc)
		}
	}
	// /oauth/token (success)
	at := e.issueAccessToken(t, "client-a", "user-1")
	rec := e.postForm("/oauth/token", "grant_type=client_credentials&scope=read", basic("client-a", "test-only-secret"))
	noStore("token", rec)
	// /oauth/authorize (redirect to login for an anonymous browser)
	rec = e.get("/oauth/authorize?" + authQuery("client-a", callback, nil))
	noStore("authorize", rec)
	// discovery documents
	noStore("openid-configuration", e.get("/.well-known/openid-configuration"))
	noStore("oauth-authorization-server", e.get("/.well-known/oauth-authorization-server"))
	// /oauth/introspect (success)
	noStore("introspect", e.postForm("/oauth/introspect", "token="+at.Value, basic("client-a", "test-only-secret")))
	// an error response (invalid client token grant)
	noStore("token-error", e.postForm("/oauth/token", "grant_type=client_credentials", basic("client-a", "wrong")))
}

// ---- POST /oauth/introspect ----

func TestIntrospectReportsAnActiveTokenForItsOwner(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")

	rec := e.postForm("/oauth/introspect", "token="+at.Value, basic("client-a", "test-only-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	body := introspectBodyVal(t, rec)
	if body["active"] != true {
		t.Fatalf("active = %v, want true (%v)", body["active"], body)
	}
	if body["client_id"] != "client-a" || body["sub"] != "user-1" || body["token_type"] != "Bearer" {
		t.Fatalf("body = %v", body)
	}
	if body["scope"] != "read write" || body["exp"] == nil || body["iat"] == nil || body["jti"] == "" {
		t.Fatalf("body is missing fields: %v", body)
	}
}

func TestIntrospectHidesAnotherClientsToken(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")

	// client-b authenticates and introspects client-a's token: the server must
	// not reveal anything, even though the token is active.
	rec := e.postForm("/oauth/introspect", "token="+at.Value, basic("client-b", "other-test-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	body := introspectBodyVal(t, rec)
	if body["active"] != false {
		t.Fatalf("active = %v, want false (client binding leak)", body["active"])
	}
	// A bound response leaks nothing beyond active:false.
	if len(body) != 1 {
		t.Fatalf("cross-client introspection leaked fields: %v", body)
	}
}

func TestIntrospectReportsInactiveForUnknownToken(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.postForm("/oauth/introspect", "token=not-a-real-token", basic("client-a", "test-only-secret"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	if body := introspectBodyVal(t, rec); body["active"] != false {
		t.Fatalf("active = %v, want false", body["active"])
	}
}

func TestIntrospectRejectsMissingToken(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.postForm("/oauth/introspect", "", basic("client-a", "test-only-secret"))
	if rec.Code != http.StatusBadRequest || jsonBody(t, rec)["error"] != "invalid_request" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
}

func TestIntrospectRequiresClientAuthentication(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")

	// Bad secret must answer 401 invalid_client with a challenge.
	rec := e.postForm("/oauth/introspect", "token="+at.Value, basic("client-a", "wrong"))
	if rec.Code != http.StatusUnauthorized || jsonBody(t, rec)["error"] != "invalid_client" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
	// Missing credentials altogether: a public client still needs client_id.
	rec = e.postForm("/oauth/introspect", "token="+at.Value)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
}

func TestIntrospectRejectsNonPOST(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.get("/oauth/introspect")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

// ---- POST /oauth/revoke ----

func TestRevokeReleasesTheTokenThenItIsInactive(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")

	rev := e.postForm("/oauth/revoke", "token="+at.Value, basic("client-a", "test-only-secret"))
	if rev.Code != http.StatusOK {
		t.Fatalf("revoke = %d %q", rev.Code, rev.Body.String())
	}

	rec := e.postForm("/oauth/introspect", "token="+at.Value, basic("client-a", "test-only-secret"))
	if body := introspectBodyVal(t, rec); body["active"] != false {
		t.Fatalf("revoked token still active: %v", body)
	}
}

func TestRevokeRejectsAnotherClientsActiveToken(t *testing.T) {
	e := newTokenEnv(t)
	addRefreshClients(t, e)
	owner := basic(confRTClient, confRTSecret)
	other := basic("client-b", "other-test-secret")
	for _, tc := range []struct {
		name, hint string
		refresh    bool
	}{
		{"access", "", false},
		{"access with refresh hint", "&token_type_hint=refresh_token", false},
		{"refresh", "", true},
		{"refresh with access hint", "&token_type_hint=access_token", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pair := e.issuePair(t, confRTClient, nil, owner)
			checkActive := func() {
				t.Helper()
				rec := e.postForm("/oauth/introspect", "token="+pair.access, owner)
				if rec.Code != http.StatusOK || jsonBody(t, rec)["active"] != true {
					t.Fatal("owner's access token is not active")
				}
			}
			checkActive()
			value := pair.access
			if tc.refresh {
				value = pair.refresh
			}
			rev := e.postForm("/oauth/revoke", "token="+value+tc.hint, other)
			if rev.Code != http.StatusBadRequest {
				t.Errorf("revoke = %d, want 400", rev.Code)
			} else if body := jsonBody(t, rev); body["error"] != "invalid_request" || len(body) != 1 {
				t.Error("expected only the generic invalid_request error")
			}
			// Neither token in the grant may be affected by the refusal.
			checkActive()
			next := e.tokenWithProof(t, refreshForm(pair.refresh, ""), nil, owner)
			if next.code != http.StatusOK || next.access == "" || next.refresh == "" {
				t.Fatal("owner could not rotate the refresh token")
			}
		})
	}
}

func TestRevokeInactiveTokensIsIdempotent(t *testing.T) {
	e := newTokenEnv(t)
	addRefreshClients(t, e)
	owner := basic(confRTClient, confRTSecret)
	other := basic("client-b", "other-test-secret")
	revoke := func(value string, auth reqOpt) {
		t.Helper()
		rec := e.postForm("/oauth/revoke", "token="+value, auth)
		if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Fatalf("revoke = %d, want empty 200", rec.Code)
		}
	}
	pair := e.issuePair(t, confRTClient, nil, owner)
	revoke(pair.access+".invalid", other)
	next := e.tokenWithProof(t, refreshForm(pair.refresh, ""), nil, owner)
	if next.code != http.StatusOK || next.refresh == "" {
		t.Fatal("expected a successful rotation")
	}
	revoke(pair.refresh, other) // already rotated
	for _, value := range []string{pair.access, next.refresh} {
		revoke(value, owner)
		revoke(value, owner)
		revoke(value, other)
	}
	if rec := e.postForm("/oauth/introspect", "token="+next.access, owner); rec.Code != http.StatusOK || jsonBody(t, rec)["active"] != false {
		t.Fatal("owner's refresh revocation did not end the grant")
	}
	pair = e.issuePair(t, confRTClient, nil, owner)
	e.clock.t = e.clock.Now().Add(authcode.DefaultRefreshTokenTTL)
	revoke(pair.access, other)
	revoke(pair.refresh, other)
}

func TestRevokeNonOwnerRefreshFamilyDeadlineWithFutureExpiry(t *testing.T) {
	const day = 24 * time.Hour
	newEnv := func(t *testing.T, refreshTTL, maxAge time.Duration) *tokenEnv {
		t.Helper()
		e := newTokenEnv(t)
		addRefreshClients(t, e)
		if refreshTTL > 0 || maxAge > 0 {
			sess, err := session.New([]byte("0123456789abcdef0123456789abcdef"), e.clock, true, e.store.Sessions())
			if err != nil {
				t.Fatal(err)
			}
			svc, err := authcode.New(authcode.Config{
				Store:               e.store,
				Clock:               e.clock,
				Random:              oauth.CryptoRandom{},
				Tokens:              e.tokens,
				RefreshTokenTTL:     refreshTTL,
				MaxRefreshFamilyAge: maxAge,
				Issuer:              issuer,
				TokenEndpoint:       issuer + "/oauth/token",
				JWKSCache:           jwtassert.NewCache(nil, false),
			})
			if err != nil {
				t.Fatal(err)
			}
			e.svc = svc
			e.h = server.New(server.Deps{
				Service: svc, Sessions: sess, Issuer: issuer, Conformance: true,
				Tokens: e.tokens,
			})
		}
		return e
	}

	owner := basic(confRTClient, confRTSecret)
	other := basic("client-b", "other-test-secret")
	cases := []struct {
		name          string
		refreshTTL    time.Duration // 0 uses default (30d)
		maxAge        time.Duration // 0 uses default (90d)
		familyCreated func(now time.Time) time.Time
		expiresAt     func(now time.Time) time.Time
		wantActive    bool
	}{
		{
			name:          "default cap before deadline with future expiry",
			familyCreated: func(now time.Time) time.Time { return now.Add(-authcode.DefaultMaxRefreshFamilyAge + time.Second) },
			expiresAt:     func(now time.Time) time.Time { return now.Add(100 * day) },
			wantActive:    true,
		},
		{
			name:          "default cap at deadline with future expiry",
			familyCreated: func(now time.Time) time.Time { return now.Add(-authcode.DefaultMaxRefreshFamilyAge) },
			expiresAt:     func(now time.Time) time.Time { return now.Add(100 * day) },
			wantActive:    false,
		},
		{
			name:          "default cap after deadline with future expiry",
			familyCreated: func(now time.Time) time.Time { return now.Add(-100 * day) },
			expiresAt:     func(now time.Time) time.Time { return now.Add(100 * day) },
			wantActive:    false,
		},
		{
			name:          "custom cap before deadline with future expiry",
			maxAge:        10 * day,
			familyCreated: func(now time.Time) time.Time { return now.Add(-10*day + time.Second) },
			expiresAt:     func(now time.Time) time.Time { return now.Add(30 * day) },
			wantActive:    true,
		},
		{
			name:          "custom cap at deadline with future expiry",
			maxAge:        10 * day,
			familyCreated: func(now time.Time) time.Time { return now.Add(-10 * day) },
			expiresAt:     func(now time.Time) time.Time { return now.Add(30 * day) },
			wantActive:    false,
		},
		{
			name:          "custom cap after deadline with future expiry",
			maxAge:        10 * day,
			familyCreated: func(now time.Time) time.Time { return now.Add(-11 * day) },
			expiresAt:     func(now time.Time) time.Time { return now.Add(30 * day) },
			wantActive:    false,
		},
		{
			name:          "legacy zero family_created_at before custom cap",
			maxAge:        10 * day,
			familyCreated: func(time.Time) time.Time { return time.Time{} },
			expiresAt:     func(now time.Time) time.Time { return now.Add(20*day + time.Second) },
			wantActive:    true,
		},
		{
			name:          "legacy zero family_created_at at custom cap",
			maxAge:        10 * day,
			familyCreated: func(time.Time) time.Time { return time.Time{} },
			expiresAt:     func(now time.Time) time.Time { return now.Add(20 * day) },
			wantActive:    false,
		},
		{
			name:          "legacy zero family_created_at after custom cap",
			maxAge:        10 * day,
			familyCreated: func(time.Time) time.Time { return time.Time{} },
			expiresAt:     func(now time.Time) time.Time { return now.Add(20*day - time.Second) },
			wantActive:    false,
		},
		{
			name:          "legacy zero family_created_at custom ttl before cap",
			refreshTTL:    15 * day,
			maxAge:        10 * day,
			familyCreated: func(time.Time) time.Time { return time.Time{} },
			expiresAt:     func(now time.Time) time.Time { return now.Add(5*day + time.Second) },
			wantActive:    true,
		},
		{
			name:          "legacy zero family_created_at custom ttl at cap",
			refreshTTL:    15 * day,
			maxAge:        10 * day,
			familyCreated: func(time.Time) time.Time { return time.Time{} },
			expiresAt:     func(now time.Time) time.Time { return now.Add(5 * day) },
			wantActive:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.refreshTTL, tc.maxAge)
			ctx := context.Background()
			now := e.clock.Now()
			raw := "rt-cap-fixture"
			if err := e.store.RefreshTokens().Create(ctx, oauth.RefreshToken{
				TokenHash:       hashHex(raw),
				FamilyID:        "fam-cap",
				GrantID:         "grant-cap",
				ClientID:        confRTClient,
				UserID:          "user-1",
				Scope:           "openid",
				ExpiresAt:       tc.expiresAt(now),
				FamilyCreatedAt: tc.familyCreated(now),
			}); err != nil {
				t.Fatal(err)
			}

			rev := e.postForm("/oauth/revoke", "token="+raw+"&token_type_hint=refresh_token", other)
			if tc.wantActive {
				if rev.Code != http.StatusBadRequest {
					t.Fatalf("non-owner revoke = %d, want 400", rev.Code)
				}
				if body := jsonBody(t, rev); body["error"] != "invalid_request" || len(body) != 1 {
					t.Fatalf("expected only generic invalid_request, got %v", body)
				}
			} else if rev.Code != http.StatusOK || rev.Body.Len() != 0 {
				t.Fatalf("non-owner revoke = %d (body len %d), want empty 200", rev.Code, rev.Body.Len())
			}

			// Non-owner revocation must never mutate the stored refresh record.
			got, err := e.store.RefreshTokens().GetByHash(ctx, hashHex(raw))
			if err != nil {
				t.Fatal(err)
			}
			if got.Consumed {
				t.Fatal("non-owner revoke mutated stored refresh token state")
			}

			// Prove owner redemption agrees with the revocation decision.
			next := e.tokenWithProof(t, refreshForm(raw, ""), nil, owner)
			if tc.wantActive {
				if next.code != http.StatusOK || next.access == "" || next.refresh == "" {
					t.Fatalf("owner could not rotate live refresh token: code=%d err=%q", next.code, next.errCode)
				}
			} else if next.code != http.StatusBadRequest || next.errCode != "invalid_grant" {
				t.Fatalf("owner refresh = %d (%q), want 400 invalid_grant", next.code, next.errCode)
			}
		})
	}
}

func TestRevokeRequiresValidClientCredentials(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")
	rec := e.postForm("/oauth/revoke", "token="+at.Value, basic("client-b", "wrong"))
	if rec.Code != http.StatusUnauthorized || jsonBody(t, rec)["error"] != "invalid_client" || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("expected 401 invalid_client with an authentication challenge")
	}
}

func TestRevokeAnswers200ForUnknownToken(t *testing.T) {
	e := newTokenEnv(t)
	rev := e.postForm("/oauth/revoke", "token=not-a-real-token", basic("client-a", "test-only-secret"))
	if rev.Code != http.StatusOK {
		t.Fatalf("revoke = %d %q", rev.Code, rev.Body.String())
	}
}

func TestRevokeRejectsMissingToken(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.postForm("/oauth/revoke", "", basic("client-a", "test-only-secret"))
	if rec.Code != http.StatusBadRequest || jsonBody(t, rec)["error"] != "invalid_request" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
}

func TestRevokeRejectsNonPOST(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.get("/oauth/revoke")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

// ---- discovery metadata ---- //

func TestMetadataAdvertisesTokenLifecycleEndpoints(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.get("/.well-known/oauth-authorization-server")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	m := jsonBody(t, rec)
	want := map[string]string{
		"introspection_endpoint": issuer + "/oauth/introspect",
		"revocation_endpoint":    issuer + "/oauth/revoke",
		"jwks_uri":               issuer + "/.well-known/jwks.json",
	}
	for k, v := range want {
		if m[k] != v {
			t.Fatalf("%s = %v, want %v", k, m[k], v)
		}
	}
}

// ---- end to end: token endpoint now issues a signed JWT ---- //

func TestTokenEndpointIssuesSignedAccessToken(t *testing.T) {
	e := newTokenEnv(t)
	// Wire a login-capable user so the authorization-code flow can complete.
	if err := e.store.Users().Create(context.Background(), oauth.User{ID: "user-1", Username: "alice", PasswordHash: func() string {
		h, err := secret.Hash(oauth.CryptoRandom{}, "test-only-password")
		if err != nil {
			t.Fatal(err)
		}
		return h
	}()}); err != nil {
		t.Fatal(err)
	}
	approveClient(t, e.store, "user-1", "client-a")
	c := e.login(t)
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, nil), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize = %d %q", rec.Code, rec.Body.String())
	}
	code := location(t, rec).Query().Get("code")
	if code == "" {
		t.Fatalf("no code in %q", rec.Header().Get("Location"))
	}

	tok := e.postForm("/oauth/token", codeForm(code), basic("client-a", "test-only-secret"))
	if tok.Code != http.StatusOK {
		t.Fatalf("token = %d %q", tok.Code, tok.Body.String())
	}
	body := jsonBody(t, tok)
	at, _ := body["access_token"].(string)
	if at == "" || body["token_type"] != "Bearer" {
		t.Fatalf("token body = %v", body)
	}
	// The access token is a three-part JWT with the RFC 9068 at+jwt typ.
	parts := strings.Split(at, ".")
	if len(parts) != 3 {
		t.Fatalf("access token is not a JWS: %q", at)
	}
}

func TestOpenIDConfigurationPublishesDiscoveryMembers(t *testing.T) {
	e := newTokenEnv(t)
	rec := e.get("/.well-known/openid-configuration")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	m := jsonBody(t, rec)
	if m["issuer"] != issuer || m["userinfo_endpoint"] != issuer+"/oauth/userinfo" || m["jwks_uri"] != issuer+"/.well-known/jwks.json" {
		t.Fatalf("doc = %v", m)
	}
	for _, k := range []string{"subject_types_supported", "id_token_signing_alg_values_supported"} {
		if m[k] == nil {
			t.Fatalf("missing %s", k)
		}
	}
}

// ---- introspection caller authentication ---- //

func TestIntrospectRefusesPublicClientIdentificationOnly(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-public", "user-1")
	rec := e.postForm("/oauth/introspect", "token="+at.Value+"&client_id=client-public")
	if rec.Code != http.StatusUnauthorized || jsonBody(t, rec)["error"] != "invalid_client" {
		t.Fatalf("status = %d %q, want 401 invalid_client", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("missing WWW-Authenticate challenge")
	}
}

func TestIntrospectStillServesConfidentialClient(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")
	rec := e.postForm("/oauth/introspect", "token="+at.Value, basic("client-a", "test-only-secret"))
	if rec.Code != http.StatusOK || jsonBody(t, rec)["active"] != true {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
}

func TestRevokePublicClientIdentificationDoesNotRevealActiveTokens(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")
	rec := e.postForm("/oauth/revoke", "token="+at.Value+"&client_id=client-public")
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatal("public client identification alone must not reveal token state")
	}
	if _, err := e.tokens.VerifyAccessToken(context.Background(), at.Value); err != nil {
		t.Fatal("public client revoked another client's token")
	}
}

func TestRevokeStillAcceptsPublicClient(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-public", "user-1")
	rec := e.postForm("/oauth/revoke", "token="+at.Value+"&client_id=client-public")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q, want 200", rec.Code, rec.Body.String())
	}
	// Revocation answers 200 for unknown tokens too, so confirm the effect.
	if _, err := e.tokens.VerifyAccessToken(context.Background(), at.Value); err == nil {
		t.Fatal("token still verifies after revocation by its public client")
	}
}

func TestMetadataDoesNotAdvertiseNoneForIntrospection(t *testing.T) {
	e := newTokenEnv(t)
	m := jsonBody(t, e.get("/.well-known/oauth-authorization-server"))
	has := func(key string) bool {
		list, _ := m[key].([]any)
		for _, v := range list {
			if v == "none" {
				return true
			}
		}
		return false
	}
	if has("introspection_endpoint_auth_methods_supported") {
		t.Fatal("introspection must not advertise none")
	}
	if !has("revocation_endpoint_auth_methods_supported") {
		t.Fatal("revocation should still advertise none")
	}
}

func TestMetadataAdvertisesIntrospectionSigningAlgs(t *testing.T) {
	e := newTokenEnv(t)
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		m := jsonBody(t, e.get(path))
		algs, ok := m["introspection_signing_alg_values_supported"].([]any)
		if !ok || len(algs) != 1 || algs[0] != "RS256" {
			t.Fatalf("%s introspection_signing_alg_values_supported = %v, want [RS256]", path, m["introspection_signing_alg_values_supported"])
		}
	}
}
