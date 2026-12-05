package authcode_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// sessionRepoHook wraps a repository so tests can inject storage failures at
// exactly one call without rewriting the rest of the store.
type sessionRepoHook struct {
	oauth.SessionRepository
	getErr error
}

func (h *sessionRepoHook) Get(ctx context.Context, id string) (oauth.Session, error) {
	if h.getErr != nil {
		return oauth.Session{}, h.getErr
	}
	return h.SessionRepository.Get(ctx, id)
}

type hookedSessionStore struct {
	oauth.Store
	sessions oauth.SessionRepository
}

func (s *hookedSessionStore) Sessions() oauth.SessionRepository { return s.sessions }

// failingIDSigner models a signing outage after access tokens were minted.
type failingIDSigner struct{}

func (failingIDSigner) Sign(context.Context, map[string]any) (string, error) {
	return "", errors.New("injected id_token signing failure")
}
func (failingIDSigner) Kid() string { return "test-kid" }

// token.Service's ID signer can be swapped to fail, so tests can prove that a
// failed redemption never records an RP that got no tokens.
func newTokenServiceForLogout(t *testing.T, st oauth.Store, clk oauth.Clock, idSigner token.Signer) *token.Service {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := jwt.NewKeySet(key)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := token.New(token.Config{
		Issuer:     "https://issuer.example",
		Signer:     jwt.NewSigner(ks, jwt.WithType("at+jwt")),
		Verifier:   jwt.NewVerifier(ks, jwt.WithRequiredType("at+jwt")),
		IDSigner:   idSigner,
		IDVerifier: jwt.NewVerifier(ks),
		Keys:       ks,
		Store:      st,
		Clock:      clk,
		Random:     oauth.CryptoRandom{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func issueSessionCode(t *testing.T, e *env, sessionID string) string {
	t.Helper()
	ctx := context.Background()
	p := params(t, "response_type", "code", "client_id", "client-oidc", "redirect_uri", callback,
		"state", "s1", "code_challenge", challenge, "code_challenge_method", "S256", "scope", "openid")
	c, uri, err := e.svc.ResolveClient(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	req, err := e.svc.ValidateRequest(c, uri, p)
	if err != nil {
		t.Fatal(err)
	}
	req.SessionID = sessionID
	code, err := e.svc.IssueCode(ctx, req, e.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func redeem(t *testing.T, e *env, code string) (authcode.TokenResponse, error) {
	t.Helper()
	return e.token(basic("client-oidc", "test-only-password"), params(t,
		"grant_type", "authorization_code", "code", code, "redirect_uri", callback, "code_verifier", verifier))
}

const testSessionID = "session-record-id"

// oidcClient registers a client allowed to request openid; newEnv's fixtures
// predate the logout-sid work and intentionally have no scopes.
func oidcClient(t *testing.T, e *env) {
	t.Helper()
	if err := e.store.Clients().Create(context.Background(), oauth.Client{
		ID: "client-oidc", AuthMethod: "client_secret_basic", SecretHash: e.user.PasswordHash,
		RedirectURIs: []string{callback}, GrantTypes: []string{"authorization_code"},
		Scopes: []string{"openid"},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRedeemRecordsClientOnlyAfterSuccess(t *testing.T) {
	e := newEnv(t)
	oidcClient(t, e)
	ctx := context.Background()
	if err := e.store.Sessions().Create(ctx, oauth.Session{
		ID: testSessionID, PublicID: "public-sid-value", Username: "alice",
		ExpiresAt: e.clock.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	svc := newTokenServiceForLogout(t, e.store, e.clock, failingIDSigner{})
	cfg := authcode.Config{Store: e.store, Clock: e.clock, Random: oauth.CryptoRandom{}, Tokens: svc, MaxConcurrentHashes: -1}
	failing, err := authcode.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.svc = failing
	code := issueSessionCode(t, e, testSessionID)
	if _, err := redeem(t, e, code); err == nil {
		t.Fatal("expected signing failure")
	}
	rec, err := e.store.Sessions().Get(ctx, testSessionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.ClientIDs) != 0 {
		t.Fatalf("client recorded despite failed redemption: %v", rec.ClientIDs)
	}
}

func TestRedeemPropagatesSessionLookupFailure(t *testing.T) {
	e := newEnv(t)
	oidcClient(t, e)
	ctx := context.Background()
	if err := e.store.Sessions().Create(ctx, oauth.Session{
		ID: testSessionID, PublicID: "public-sid-value", Username: "alice",
		ExpiresAt: e.clock.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	hook := &sessionRepoHook{SessionRepository: e.store.Sessions(), getErr: errors.New("injected database failure")}
	e.store = &hookedSessionStore{Store: e.store, sessions: hook}
	svc, err := authcode.New(authcode.Config{Store: e.store, Clock: e.clock, Random: oauth.CryptoRandom{}, MaxConcurrentHashes: -1})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	code := issueSessionCode(t, e, testSessionID)
	if _, err := redeem(t, e, code); err == nil {
		t.Fatal("session lookup failure was silently ignored")
	}
}
