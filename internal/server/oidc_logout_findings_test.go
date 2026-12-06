package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// logoutConfirm performs the confirmation-form POST that follows a mismatched
// or hintless GET. It uses the browser cookie and the CSRF token from the page.
func logoutConfirm(t *testing.T, env *channelEnv, page, cookieValue string) *httptest.ResponseRecorder {
	t.Helper()
	token := confirmationToken(t, page)
	form := url.Values{"csrf_token": {token}}
	// Preserve the RP fields the confirmation page carried forward.
	for _, name := range []string{"client_id", "post_logout_redirect_uri", "state"} {
		for _, v := range parseHiddenInputs(page, name) {
			form.Add(name, v)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/oauth/logout", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	name, value, _ := strings.Cut(cookieValue, "=")
	r.AddCookie(&http.Cookie{Name: name, Value: value})
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, r)
	return rec
}

func parseHiddenInputs(page, name string) []string {
	var out []string
	marker := `name="` + name + `" value="`
	for {
		i := strings.Index(page, marker)
		if i < 0 {
			return out
		}
		page = page[i+len(marker):]
		j := strings.IndexByte(page, '"')
		if j < 0 {
			return out
		}
		out = append(out, page[:j])
		page = page[j:]
	}
}

// A stale ID token for another user must never determine the subject of a
// back-channel logout token, even after the user confirms the mismatched hint.
func TestBackchannelLogoutUsesSessionSubjectForMismatchedHint(t *testing.T) {
	r := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	defer srv.Close()
	e := newChannelEnv(t, []channelClient{{id: "client-logout", loggedIn: true, backURI: srv.URL + "/back"}})
	c := e.loginAndIssueTokens(t)
	victim, err := e.tokens.IssueIDToken(context.Background(), token.IDTokenParams{ClientID: "client-logout", Subject: "user-victim"})
	if err != nil {
		t.Fatal(err)
	}
	page := e.getWithCookie(logoutGet(victim, "", "", ""), c)
	if page.Code != http.StatusOK || !strings.Contains(strings.ToLower(page.Body.String()), "confirm logout") {
		t.Fatalf("mismatched hint page = %d %q", page.Code, page.Body.String())
	}
	rec := logoutConfirm(t, e, page.Body.String(), c)
	if rec.Code != http.StatusOK && rec.Code != http.StatusFound {
		t.Fatalf("confirmed logout = %d %q", rec.Code, rec.Body.String())
	}
	posts := r.received()
	if len(posts) != 1 {
		t.Fatalf("posts = %d, want 1", len(posts))
	}
	claims := verifyLogoutToken(t, e, posts[0].form.Get("logout_token"))
	assertClaim(t, claims, "sub", "user-1")
}

// The normal confirmation path (no id_token_hint at all) identifies the user
// through the ending session; back-channel notifications must still be sent.
func TestBackchannelLogoutWithoutHintUsesSessionSubject(t *testing.T) {
	r := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	defer srv.Close()
	e := newChannelEnv(t, []channelClient{{id: "client-logout", loggedIn: true, backURI: srv.URL + "/back"}})
	c := e.loginAndIssueTokens(t)
	page := e.getWithCookie("/oauth/logout", c)
	if page.Code != http.StatusOK || !strings.Contains(strings.ToLower(page.Body.String()), "confirm logout") {
		t.Fatalf("hintless logout page = %d %q", page.Code, page.Body.String())
	}
	rec := logoutConfirm(t, e, page.Body.String(), c)
	if rec.Code != http.StatusOK && rec.Code != http.StatusFound {
		t.Fatalf("confirmed logout = %d %q", rec.Code, rec.Body.String())
	}
	posts := r.received()
	if len(posts) != 1 {
		t.Fatalf("posts = %d, want 1 (hintless confirmation must notify)", len(posts))
	}
	claims := verifyLogoutToken(t, e, posts[0].form.Get("logout_token"))
	assertClaim(t, claims, "sub", "user-1")
}

// A non-public registered back-channel URI must not be contacted by the
// production HTTP client: registration is the only source of the target, and
// a registrant must not be able to make the server POST to loopback/RFC1918.
func TestBackchannelRejectsNonPublicTargetWithDefaultClient(t *testing.T) {
	r := &receiver{}
	srv := httptest.NewServer(http.HandlerFunc(r.serve))
	defer srv.Close()
	e := newChannelEnv(t, []channelClient{{id: "client-logout", loggedIn: true, backURI: srv.URL + "/back"}})
	// newChannelEnv injects a permissive client for receiver tests; reset to
	// the production client with the public-only dialer.
	e.useDefaultLogoutClient()
	c := e.loginAndIssueTokens(t)
	rec := e.getWithCookie(logoutGet(e.idToken(t), "", "", ""), c)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d", rec.Code)
	}
	if got := len(r.received()); got != 0 {
		t.Fatalf("loopback receiver received %d posts with the default client", got)
	}
}

// Slow RPs must not add their timeouts serially: one overall deadline bounds
// delivery so logout is never held up by N slow endpoints.
func TestBackchannelDeliverySharesOneOverallDeadline(t *testing.T) {
	r := &receiver{delay: 5 * time.Second}
	srv1 := httptest.NewServer(http.HandlerFunc(r.serve))
	defer srv1.Close()
	srv2 := httptest.NewServer(http.HandlerFunc(r.serve))
	defer srv2.Close()
	e := newChannelEnv(t, []channelClient{
		{id: "client-logout", loggedIn: true, backURI: srv1.URL + "/back"},
		{id: "client-two", loggedIn: true, backURI: srv2.URL + "/back"},
	})
	c := e.loginAndIssueTokens(t)
	start := time.Now()
	rec := e.getWithCookie(logoutGet(e.idToken(t), "", "", ""), c)
	if rec.Code != http.StatusOK {
		t.Fatalf("logout = %d", rec.Code)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("two slow receivers delayed logout for %v", elapsed)
	}
}
