package server_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/dpop"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

const (
	stepUpPath = "/conformance/protected"
	stepUpMeta = `resource_metadata="` + issuer + `/.well-known/oauth-protected-resource"`
)

func TestConformanceStepUpRoutes(t *testing.T) {
	off := newStepupEnv(t, false)
	for _, path := range []string{stepUpPath, "/conformance/capabilities"} {
		if rec := off.do(t, http.MethodGet, path); rec.Code != http.StatusNotFound {
			t.Errorf("%s outside conformance: got %d", path, rec.Code)
		}
	}
	e := newTokenEnv(t)
	rec := e.get("/conformance/capabilities")
	caps := jsonBody(t, rec)["capabilities"]
	if rec.Code != 200 || !containsAny(caps, "step-up-acr-login") || !containsAny(caps, "step-up-protected-resource") || containsAny(caps, "protected-resource-registry") {
		t.Fatalf("capabilities: %d %v", rec.Code, caps)
	}
	if rec := e.postForm(stepUpPath, ""); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST protected: got %d", rec.Code)
	}
}

func TestConformanceStepUpIntrospectionRequiresClient(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")
	for accept, status := range map[string]int{
		"application/json":                    http.StatusUnauthorized, // RFC 7662
		"application/token-introspection+jwt": http.StatusBadRequest,   // RFC 9701 B5
	} {
		rec := e.postForm("/oauth/introspect", "token="+at.Value, header("Accept", accept))
		if rec.Code != status || jsonBody(t, rec)["error"] != "invalid_client" {
			t.Errorf("%s: got %d %q, want %d invalid_client", accept, rec.Code, rec.Body, status)
		}
	}
}

func TestConformanceStepUpCredentials(t *testing.T) {
	e := newTokenEnv(t)
	const target = stepUpPath + "?acr=strong&max_age=10"
	rec := e.get(target)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "Bearer "+stepUpMeta || jsonBody(t, rec)["error"] != "invalid_request" {
		t.Fatalf("missing credentials: %d %v %q", rec.Code, rec.Header(), rec.Body)
	}
	checkInvalid := func(name, value string) {
		t.Helper()
		rec := e.get(target, header("Authorization", "Bearer "+value))
		if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token", `+stepUpMeta || jsonBody(t, rec)["error"] != "invalid_token" {
			t.Errorf("%s: %d %v %q", name, rec.Code, rec.Header(), rec.Body)
		}
	}
	checkInvalid("invalid", "not-a-token")
	for name, p := range map[string]token.IssueParams{
		"wrong audience": {Audience: []string{issuer + "/other"}},
		"DPoP bound":     {Audience: []string{issuer}, JKT: "proof-key"},
		"mTLS bound":     {Audience: []string{issuer}, X5tS256: "certificate"},
	} {
		p.ClientID, p.Subject, p.Scope = "client-a", "user-1", "read"
		at, err := e.tokens.Issue(t.Context(), p)
		must(t, err)
		checkInvalid(name, at.Value)
	}
	revoked := e.issueAccessToken(t, "client-a", "user-1")
	must(t, e.tokens.Revoke(t.Context(), revoked.Value, "client-a", "access_token"))
	checkInvalid("revoked", revoked.Value)
	expired := e.issueAccessToken(t, "client-a", "user-1")
	e.clock.t = expired.ExpiresAt.Add(time.Minute)
	checkInvalid("expired", expired.Value)
}

func TestConformanceStepUpRequirements(t *testing.T) {
	e := newTokenEnvDeps(t, func(clk oauth.Clock) dpop.ReplayStore {
		return dpop.NewMemoryReplayStore(clk, 1000)
	}, func(clk oauth.Clock, d *server.Deps) { d.Clock = clk })
	now := e.clock.Now()
	issue := func(acr string, authTime time.Time) reqOpt {
		t.Helper()
		at, err := e.tokens.Issue(t.Context(), token.IssueParams{
			ClientID: "client-a", Subject: "user-1", UserDelegated: true, Scope: "openid",
			Audience: []string{issuer + "/other", issuer}, ACR: acr, AuthTime: authTime,
		})
		must(t, err)
		return header("Authorization", "Bearer "+at.Value)
	}
	fresh := issue(acrSilver, now.Add(-10*time.Second))
	const maxAge = "18446744073709551615" // Largest valid uint64, not a duration.
	// A future Unix second near the signed limit can wrap time.Time's
	// internal epoch offset. It must never qualify as a past login.
	farFuture := time.Unix(1<<63-4096, 0)
	for _, tc := range []struct {
		query string
		auth  reqOpt
	}{
		{"", issue("", time.Time{})},
		{"acr=" + acrSilver, issue(acrSilver, time.Time{})},
		{"max_age=0", issue("", now)},
		{"max_age=" + maxAge, fresh},
		{"acr=" + acrSilver + "&max_age=10", fresh},
	} {
		rec := e.get(stepUpPath+"?"+tc.query, tc.auth)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" || strings.TrimSpace(rec.Body.String()) != "{}" || rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%q: %d %v %q", tc.query, rec.Code, rec.Header(), rec.Body)
		}
	}
	const acrParam = `acr_values="` + acrSilver + `"`
	for _, tc := range []struct {
		query, params string
		auth          reqOpt
	}{
		{"acr=" + acrSilver, acrParam, issue(acrBasic, now)},
		{"acr=" + acrSilver, acrParam, issue("", now)},
		{"max_age=9", `max_age="9"`, fresh},
		{"max_age=60", `max_age="60"`, issue(acrSilver, time.Time{})},
		{"max_age=60", `max_age="60"`, issue(acrSilver, now.Add(time.Second))},
		{"max_age=" + maxAge, `max_age="` + maxAge + `"`, issue(acrSilver, farFuture)},
		{"acr=" + acrSilver + "&max_age=0", acrParam + `, max_age="0"`, fresh},
		{"acr=" + acrSilver + "&max_age=60", acrParam + `, max_age="60"`, issue(acrBasic, now)},
	} {
		rec := e.get(stepUpPath+"?"+tc.query, tc.auth)
		if rec.Code != 401 || jsonBody(t, rec)["error"] != "insufficient_user_authentication" {
			t.Errorf("%q: got %d %q", tc.query, rec.Code, rec.Body)
			continue
		}
		challenge := rec.Header().Get("WWW-Authenticate")
		desc, ok := strings.CutPrefix(challenge, `Bearer error="insufficient_user_authentication", error_description="`)
		desc, end := strings.CutSuffix(desc, `", `+tc.params+`, `+stepUpMeta)
		if !ok || !end || desc == "" || strings.ContainsAny(desc, "\"\r\n") {
			t.Errorf("%q: unexpected challenge %q", tc.query, challenge)
		}
	}
}

func TestConformanceStepUpInvalidQuery(t *testing.T) {
	e := newTokenEnv(t)
	at := e.issueAccessToken(t, "client-a", "user-1")
	for _, query := range []string{
		"acr=", "acr=a&acr=b", "acr=a+b", "acr=x%0D%0AX-Injected:1", "acr=%22", "acr=%5C",
		"acr=%00", "acr=%09", "acr=%7F", "acr=%C3%A9", "acr=%ff", "acr=%zz", "acr=a;max_age=1",
		"max_age=", "max_age=-1", "max_age=%2B2", "max_age=1.5", "max_age=2&max_age=0",
		"max_age=18446744073709551616", "max_age=%zz", "acr=ok&max_age=1%0a",
	} {
		rec := e.get(stepUpPath+"?"+query, header("Authorization", "Bearer "+at.Value))
		if rec.Code != 400 || jsonBody(t, rec)["error"] != "invalid_request" || rec.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("%q: %d %v %q", query, rec.Code, rec.Header(), rec.Body)
		}
	}
}
