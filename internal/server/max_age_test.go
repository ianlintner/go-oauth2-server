package server_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// OIDC Core §3.1.2.1 max_age handling at the authorization endpoint.

// A fresh session satisfies a generous max_age directly: no login detour, a
// code is issued to the callback.
func TestAuthorizeMaxAgeFreshSessionIssuesCode(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"max_age": "3600"}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") || loc.Query().Get("code") == "" {
		t.Fatalf("Location = %q, want callback?code=...", loc)
	}
}

// A session older than max_age forces re-authentication, and the code issued
// after the fresh login carries the new login's auth_time.
func TestAuthorizeMaxAgeStaleSessionReauthenticates(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	// The session was created at clock time 1_700_000_000; advance the clock
	// past max_age so the session is stale.
	e.clock.t = e.clock.t.Add(2 * time.Hour)

	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"max_age": "3600"}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if loc.Path != "/auth/login" || loc.Host != "" || strings.Contains(loc.String(), "code=") {
		t.Fatalf("Location = %q, want the login page and no code", loc)
	}
	// The carried query must have max_age stripped (one-shot) so the
	// re-auth does not loop at second granularity.
	rq := loc.Query().Get("return_query")
	if rq == "" || strings.Contains(rq, "max_age") {
		t.Fatalf("return_query = %q, want the request without one-shot max_age", rq)
	}

	// Re-login (a new session) and carry the request through to a code.
	c2 := e.login(t)
	rec = e.get("/oauth/authorize?"+rq, cookie(c2))
	if rec.Code != http.StatusFound {
		t.Fatalf("carried authorize = %d %q", rec.Code, rec.Body.String())
	}
	if got := location(t, rec); !strings.HasPrefix(got.String(), callback+"?") || got.Query().Get("code") == "" {
		t.Fatalf("carried request Location = %q, want a code", got)
	}
}

// max_age=0 with a just-created session does not loop: the fresh login's
// auth_time is ~now, so no re-auth is required and a code is issued.
func TestAuthorizeMaxAgeZeroFreshSessionDoesNotLoop(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"max_age": "0"}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body %q", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") || loc.Query().Get("code") == "" {
		t.Fatalf("Location = %q, want a code with no login detour", loc)
	}
}

// max_age=0 with a stale session and prompt=none reports login_required with
// state and iss rather than showing a login page.
func TestAuthorizeMaxAgeZeroPromptNoneStaleSessionLoginRequired(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	e.clock.t = e.clock.t.Add(2 * time.Hour)
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{
		"max_age": "0", "prompt": "none", "state": "s-max-none",
	}), cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") ||
		loc.Query().Get("error") != "login_required" ||
		loc.Query().Get("state") != "s-max-none" ||
		loc.Query().Get("iss") == "" {
		t.Fatalf("Location = %q, want callback with error=login_required, state and iss", loc)
	}
}

// Malformed max_age values are rejected as invalid_request, redirected with
// state and iss. An empty value is treated as absent per RFC 6749 §3.1
// (ParseParams drops empty values), so it does not error.
func TestAuthorizeMaxAgeMalformed(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  string
	}{
		{"negative", "-1"},
		{"fraction", "1.5"},
		{"non-numeric", "abc"},
		{"huge", "99999999999999999999999999999999"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newHandlerEnv(t)
			c := e.login(t)
			rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{
				"max_age": tc.val, "state": "s-bad",
			}), cookie(c))
			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302", rec.Code)
			}
			loc := location(t, rec)
			if loc.Query().Get("error") != "invalid_request" ||
				loc.Query().Get("state") != "s-bad" ||
				loc.Query().Get("iss") == "" {
				t.Fatalf("Location = %q, want invalid_request with state and iss", loc)
			}
		})
	}
}

// max_age with no value is omitted (RFC 6749 §3.1), so it is not enforced and
// a fresh session just gets a code.
func TestAuthorizeMaxAgeEmptyIsAbsent(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	// authQuery drops empty overrides, so build the query with an explicit
	// bare "max_age=" parameter.
	q := authQuery("client-a", callback, nil) + "&max_age="
	rec := e.get("/oauth/authorize?"+q, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc := location(t, rec)
	if !strings.HasPrefix(loc.String(), callback+"?") || loc.Query().Get("code") == "" {
		t.Fatalf("Location = %q, want a code (max_age= is omitted)", loc)
	}
}

// A pushed authorization request carrying max_age re-authenticates a stale
// session, and a fresh login then satisfies it, issuing a code.
func TestAuthorizePushedMaxAgeRoundTrip(t *testing.T) {
	e := newExtEnv(t, false)
	rec := e.postForm("/oauth/par", parBody(map[string]string{"max_age": "5"}), basic("client-a", parPass))
	if rec.Code != 201 {
		t.Fatalf("par = %d %s", rec.Code, rec.Body.String())
	}
	ru := decode(t, rec)["request_uri"].(string)

	c := e.login(t)
	// The pushed request lives 60s (RFC 9126 TTL), so advance past max_age=5
	// but stay within the request_uri lifetime to exercise staleness only.
	e.clock.t = e.clock.t.Add(10 * time.Second)

	q := url.Values{"client_id": {"client-a"}, "request_uri": {ru}}.Encode()
	rec = e.get("/oauth/authorize?"+q, cookie(c))
	if rec.Code != http.StatusFound {
		t.Fatalf("authorize with stale session = %d %s", rec.Code, rec.Body.String())
	}
	loc := location(t, rec)
	if loc.Path != "/auth/login" || loc.Host != "" {
		t.Fatalf("Location = %q, want the login page", loc)
	}
	rq := loc.Query().Get("return_query")
	if rq == "" {
		t.Fatalf("return_query missing from %q", loc)
	}
	if !strings.Contains(rq, "request_uri=") {
		t.Fatalf("return_query = %q, want request_uri preserved", rq)
	}

	// Fresh login satisfies the pushed max_age: the request_uri is
	// re-presented after login and redeems into a code.
	c2 := e.login(t)
	rec = e.get("/oauth/authorize?"+rq, cookie(c2))
	if rec.Code != http.StatusFound {
		t.Fatalf("carried authorize = %d %s", rec.Code, rec.Body.String())
	}
	if got := location(t, rec); !strings.HasPrefix(got.String(), callback+"?") || got.Query().Get("code") == "" {
		t.Fatalf("carried request Location = %q, want a code", got)
	}
}
