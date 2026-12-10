package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/dpop"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/observability"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
)

// metricsEnv wires an independent Metrics instance into a tokenEnv so the
// failed-authentication counter can be read back from /metrics.
func metricsEnv(t *testing.T) (*tokenEnv, *observability.Metrics) {
	t.Helper()
	m := observability.New()
	e := newTokenEnvDeps(t, func(clk oauth.Clock) dpop.ReplayStore {
		return dpop.NewMemoryReplayStore(clk, 1000)
	}, func(_ oauth.Clock, d *server.Deps) { d.Metrics = m })
	return e, m
}

func failedAuthCount(t *testing.T, m *observability.Metrics) int {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics status = %d", rec.Code)
	}
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, "oauth2_server_failed_authentications_total ") {
			v, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "oauth2_server_failed_authentications_total ")))
			if err != nil {
				t.Fatalf("bad counter value %q: %v", line, err)
			}
			return v
		}
	}
	t.Fatalf("no failed-auth sample in exposition:\n%s", rec.Body.String())
	return 0
}

func TestFailedAuthCounterUnknownClient(t *testing.T) {
	e, m := metricsEnv(t)
	before := failedAuthCount(t, m)
	rec := e.postForm("/oauth/token", "grant_type=client_credentials&client_id=nobody&client_secret=bad&scope=read")
	if jsonBody(t, rec)["error"] != "invalid_client" {
		t.Fatalf("status = %d body = %q", rec.Code, rec.Body.String())
	}
	if got := failedAuthCount(t, m); got != before+1 {
		t.Fatalf("counter %d -> %d, want +1", before, got)
	}
}

func TestFailedAuthCounterBadSecretEveryClientAuthPath(t *testing.T) {
	cases := []struct{ name, path, body string }{
		{"token", "/oauth/token", "grant_type=client_credentials&scope=read"},
		{"introspect", "/oauth/introspect", "token=some-token"},
		{"revoke", "/oauth/revoke", "token=some-token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, m := metricsEnv(t)
			before := failedAuthCount(t, m)
			rec := e.postForm(tc.path, tc.body, basic("client-cc", "wrong-secret"))
			if jsonBody(t, rec)["error"] != "invalid_client" {
				t.Fatalf("status = %d body = %q", rec.Code, rec.Body.String())
			}
			if got := failedAuthCount(t, m); got != before+1 {
				t.Fatalf("counter %d -> %d, want +1", before, got)
			}
		})
	}
}

func TestFailedAuthCounterBadRefreshToken(t *testing.T) {
	e, m := metricsEnv(t)
	before := failedAuthCount(t, m)
	rec := e.postForm("/oauth/token", "grant_type=refresh_token&refresh_token=no-such-refresh-token", basic("client-rt", "rt-test-secret"))
	if jsonBody(t, rec)["error"] != "invalid_grant" {
		t.Fatalf("status = %d body = %q", rec.Code, rec.Body.String())
	}
	if got := failedAuthCount(t, m); got != before+1 {
		t.Fatalf("counter %d -> %d, want +1", before, got)
	}
}

func TestFailedAuthCounterBadPasswordAndUnknownUser(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"bad password", "username=alice&password=wrong"},
		{"unknown user", "username=nobody&password=test-only-password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, m := metricsEnv(t)
			h, err := secret.Hash(oauth.CryptoRandom{}, "test-only-password")
			if err != nil {
				t.Fatal(err)
			}
			if err := e.store.Users().Create(context.Background(), oauth.User{ID: "1", Username: "alice", PasswordHash: h, Scopes: []string{"read"}}); err != nil {
				t.Fatal(err)
			}
			before := failedAuthCount(t, m)
			rec := e.postForm("/auth/login", tc.body)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("login status = %d body = %q", rec.Code, rec.Body.String())
			}
			if got := failedAuthCount(t, m); got != before+1 {
				t.Fatalf("counter %d -> %d, want +1", before, got)
			}
		})
	}
}

func TestFailedAuthCounterDoesNotCountSuccessOrUnrelatedErrors(t *testing.T) {
	e, m := metricsEnv(t)
	before := failedAuthCount(t, m)
	if rec := e.postForm("/oauth/token", "grant_type=client_credentials", basic("client-cc", "test-only-secret")); rec.Code != http.StatusOK {
		t.Fatalf("client credentials success = %d %q", rec.Code, rec.Body.String())
	}
	if rec := e.postForm("/oauth/token?foo=bar", "grant_type=client_credentials", basic("client-cc", "test-only-secret")); rec.Code != http.StatusBadRequest {
		t.Fatalf("unrelated 4xx = %d %q", rec.Code, rec.Body.String())
	}
	if got := failedAuthCount(t, m); got != before {
		t.Fatalf("counter changed on successful/unrelated requests: %d -> %d", before, got)
	}
}
