package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// registerClient adds a fresh client with the given redirect URIs so a test
// can exercise modes against a non-default callback (including an RFC 8252
// native scheme for form_post action rendering).
func (e *handlerEnv) registerClient(t *testing.T, id string, public bool, redirects ...string) {
	t.Helper()
	c := oauth.Client{
		ID: id, AuthMethod: "none", Public: public,
		RedirectURIs: redirects, GrantTypes: []string{"authorization_code"},
	}
	if !public {
		c.AuthMethod = "client_secret_basic"
	}
	if err := e.store.Clients().Create(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	approveClient(t, e.store, "user-1", id)
}

// authorizeMode runs GET /oauth/authorize for a logged-in user and a specific
// response_mode value ("" omits it), returning the recorder.
func (e *handlerEnv) authorizeMode(t *testing.T, clientID, redirect, mode string, cookie string) *httptest.ResponseRecorder {
	t.Helper()
	override := map[string]string{}
	if mode != "" {
		override["response_mode"] = mode
	}
	return e.get("/oauth/authorize?"+authQuery(clientID, redirect, override), cookieFor(cookie))
}

// formPostFields parses the hidden inputs of a form_post HTML response into an
// ordered (name, value) map, preserving duplicates only by last-write.
func formPostFields(t *testing.T, body string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, `<input type="hidden" name="`) {
			continue
		}
		rest := strings.TrimSuffix(strings.TrimPrefix(line, `<input type="hidden" name="`), ">")
		rest = strings.TrimSuffix(rest, `"`)
		eq := strings.Index(rest, `" value="`)
		if eq < 0 {
			t.Fatalf("malformed hidden input %q", line)
		}
		out[rest[:eq]] = rest[eq+len(`" value="`):]
	}
	return out
}

// cookieFor converts a "name=value" cookie string into a reqOpt, or is nil for
// "".
func cookieFor(c string) func(*http.Request) {
	if c == "" {
		return nil
	}
	return cookie(c)
}

// A success response_mode=fragment delivers code/state/iss in the fragment,
// never in the query, and always uses the configured issuer.
func TestAuthorizeSuccessFragmentMode(t *testing.T) {
	e := newHandlerEnv(t)
	c := e.login(t)
	rec := e.authorizeMode(t, "client-a", callback, "fragment", c)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, callback+"#") {
		t.Fatalf("Location = %q, want fragment on %s", loc, callback)
	}
	fv, err := url.ParseQuery(strings.TrimPrefix(loc, callback+"#"))
	if err != nil {
		t.Fatalf("fragment not a query: %v", err)
	}
	if fv.Get("code") == "" || fv.Get("state") != "s1" || fv.Get("iss") != issuer {
		t.Fatalf("fragment = %v", fv)
	}
	if strings.Contains(loc, "?") {
		t.Fatalf("Location has a query: %q", loc)
	}
}

// A success response_mode=form_post renders the auto-submitting form with the
// exact CSP, a single Content-Type, sorted name="..." value="..." inputs, and
// iss equal to the configured issuer.
func TestAuthorizeSuccessFormPostMode(t *testing.T) {
	e := newHandlerEnv(t)
	rec := e.authorizeMode(t, "client-a", callback, "form_post", e.login(t))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if ct := rec.Header().Values("Content-Type"); len(ct) != 1 || ct[0] != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %v", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q", cc)
	}
	if pragma := rec.Header().Get("Pragma"); pragma != "no-cache" {
		t.Fatalf("Pragma = %q", pragma)
	}
	const wantCSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; script-src 'sha256-8lDeP0UDwCO6/RhblgeH/ctdBzjVpJxrXizsnIk3cEQ='"
	if csp := rec.Header().Get("Content-Security-Policy"); csp != wantCSP {
		t.Fatalf("CSP = %q\nwant %q", csp, wantCSP)
	}
	if strings.Contains(rec.Header().Get("Content-Security-Policy"), "unsafe-inline") || strings.Contains(rec.Header().Get("Content-Security-Policy"), "form-action") {
		t.Fatalf("CSP must omit unsafe-inline and form-action: %q", rec.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(body, `method="post" action="`+callback+`"`) {
		t.Fatalf("form action missing from %q", body)
	}
	f := formPostFields(t, body)
	if f["code"] == "" || f["state"] != "s1" || f["iss"] != issuer {
		t.Fatalf("hidden inputs = %v", f)
	}
	if !strings.Contains(body, `name="code" value="`) {
		t.Fatalf("input attribute order wrong (want name before value): %q", body)
	}
	if !strings.Contains(body, `<noscript><button type="submit">Continue</button></noscript>`) {
		t.Fatalf("noscript fallback missing")
	}
	if !strings.Contains(body, `<script>document.forms[0].submit();</script>`) {
		t.Fatalf("inline submit script missing")
	}
}

// The default (omitted) response_mode still delivers via query, exactly as
// before.
func TestAuthorizeOmitsQueryModeByDefault(t *testing.T) {
	e := newHandlerEnv(t)
	rec := e.authorizeMode(t, "client-a", callback, "", e.login(t))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.Contains(loc, callback+"?code=") {
		t.Fatalf("Location = %q", loc)
	}
}

// An unknown response_mode is invalid_request to the resource owner (HTTP
// 400, JSON, no-store), never a redirect.
func TestAuthorizeUnknownResponseModeRefused(t *testing.T) {
	e := newHandlerEnv(t)
	rec := e.authorizeMode(t, "client-a", callback, "web_message", e.login(t))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("unknown response_mode must not redirect, Location = %q", loc)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q", cc)
	}
	body := jsonBody(t, rec)
	if body["error"] != "invalid_request" || body["error_description"] != "unsupported response_mode" {
		t.Fatalf("body = %v", body)
	}
}

// Redirectable errors respect the requested fragment mode: iss is the issuer
// and everything lands in the fragment.
func TestAuthorizeFragmentModeRedirectableErrors(t *testing.T) {
	e := newHandlerEnv(t)
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"response_mode": "fragment", "scope": "forbidden"}), cookie(e.login(t)))
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	fv, err := url.ParseQuery(strings.TrimPrefix(rec.Header().Get("Location"), callback+"#"))
	if err != nil {
		t.Fatal(err)
	}
	if fv.Get("error") != "invalid_scope" || fv.Get("iss") != issuer || fv.Get("state") != "s1" {
		t.Fatalf("fragment = %v", fv)
	}
}

// Redirectable errors respect form_post mode and escape injected state.
func TestAuthorizeFormPostModeEscapesStateXSS(t *testing.T) {
	e := newHandlerEnv(t)
	payload := `<script>alert('xss')</script>&`
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"response_mode": "form_post", "state": payload}), cookie(e.login(t)))
	// A logged-in user with a stored approval issues a code (200 form_post),
	// so the injected state is only observable on the success form. Verify it
	// is escaped in the HTML (html/template would escape < and >).
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `<script>alert('xss')</script>`) {
		t.Fatalf("XSS payload was not escaped")
	}
}

// form_post with a registered RFC 8252 native scheme renders the action
// verbatim (no #ZgotmplZ).
func TestFormPostRendersNativeSchemeVerbatim(t *testing.T) {
	e := newHandlerEnv(t)
	e.registerClient(t, "native", true, "com.example.app:/oauth2redirect")
	rec := e.authorizeMode(t, "native", "com.example.app:/oauth2redirect", "form_post", e.login(t))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `action="com.example.app:/oauth2redirect"`) {
		t.Fatalf("action not verbatim: %q", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "ZgotmplZ") {
		t.Fatalf("action was rewritten to #ZgotmplZ")
	}
}

// form_post omits an absent state parameter (no spurious empty input).
func TestFormPostOmitsAbsentState(t *testing.T) {
	e := newHandlerEnv(t)
	rec := e.get("/oauth/authorize?"+authQuery("client-a", callback, map[string]string{"response_mode": "form_post", "state": ""}), cookie(e.login(t)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d %q", rec.Code, rec.Body.String())
	}
	f := formPostFields(t, rec.Body.String())
	if _, ok := f["state"]; ok {
		t.Fatalf("state input present for an absent state: %v", f)
	}
	if f["code"] == "" || f["iss"] != issuer {
		t.Fatalf("hidden inputs = %v", f)
	}
}

// The consent-denial (access_denied) redirectable error honors fragment mode
// with the configured issuer.
func TestConsentDenialFragmentMode(t *testing.T) {
	e := newHandlerEnv(t)
	// A user with no stored approval for this client forces the consent flow.
	e.registerClient(t, "unapproved", true, callback)
	c := e.newUser(t, "user-2", "bob")
	rec := e.get("/oauth/authorize?"+authQuery("unapproved", callback, map[string]string{"response_mode": "fragment"}), cookie(c))
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), "/auth/consent") {
		t.Fatalf("expected consent redirect, got %d %q", rec.Code, rec.Header().Get("Location"))
	}
	// Deny via the consent form, using the same return_query and a matching
	// CSRF.
	rq := authQuery("unapproved", callback, map[string]string{"response_mode": "fragment"})
	deny := e.postForm("/auth/consent", url.Values{
		"return_query": {rq},
		"csrf":         {e.sess.CSRFToken("bob", "consent|"+rq)},
		"decision":     {"deny"},
	}.Encode(), cookie(c))
	if deny.Code != http.StatusFound {
		t.Fatalf("deny status = %d %q", deny.Code, deny.Body.String())
	}
	fv, err := url.ParseQuery(strings.TrimPrefix(deny.Header().Get("Location"), callback+"#"))
	if err != nil {
		t.Fatal(err)
	}
	if fv.Get("error") != "access_denied" || fv.Get("iss") != issuer {
		t.Fatalf("fragment = %v", fv)
	}
}

// Discovery advertises the closed response_modes_supported set.
func TestMetadataAdvertisesResponseModesSupported(t *testing.T) {
	e := newHandlerEnv(t)
	rec := e.get("/.well-known/openid-configuration")
	m := jsonBody(t, rec)
	rm, ok := m["response_modes_supported"].([]any)
	if !ok {
		t.Fatalf("response_modes_supported missing or wrong type: %v", m["response_modes_supported"])
	}
	var got []string
	for _, v := range rm {
		got = append(got, v.(string))
	}
	if strings.Join(got, ",") != "query,fragment,form_post" {
		t.Fatalf("response_modes_supported = %v", got)
	}
}
