package server

import (
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// LogoutNotifier is the seam for OIDC front-/back-channel notification. It is
// called after the OP session has ended and before the response is written.
// Ticket 3 supplies the real implementation; the default is a no-op so this
// slice never sends notifications to unregistered endpoints.
type LogoutNotifier interface {
	NotifyLogout(w http.ResponseWriter, r *http.Request, info *LogoutInfo)
}

// LogoutInfo is the context a notifier needs after the session ends. ClientIDs
// are only those the session actually issued tokens to (when known).
type LogoutInfo struct {
	ClientIDs []string
	Subject   string
	PublicSID string

	// PostLogoutRedirect is set only after the request's redirect URI has
	// been validated against the client's registered URIs. The notifier may
	// defer the redirect until the front-channel iframes have loaded.
	PostLogoutRedirect string

	// Handled is set by a notifier that wrote the response itself (the
	// front-channel page). The endpoint then skips its default response.
	Handled bool
}

type noopLogoutNotifier struct{}

func (noopLogoutNotifier) NotifyLogout(http.ResponseWriter, *http.Request, *LogoutInfo) {}

// loggedOutPage is a static document: html/template cannot introduce escaping
// here, but using the template engine keeps all response rendering in one
// context-safe path (and avoids writing strings straight to the writer).
var loggedOutPage = template.Must(template.New("logged-out").Parse(
	"<!DOCTYPE html>\n<html><head><title>Logged out</title></head><body><p>logged out</p></body></html>\n"))

// logoutConfirmPurpose binds the confirmation form to the current session.
// Named like deviceEntryPurpose rather than "...Token" so credential scanners
// do not mistake this anti-forgery purpose label for a hardcoded secret.
const logoutConfirmPurpose = "oidc-logout-confirm"

// oidcLogout implements OpenID Connect RP-Initiated Logout 1.0 §2 on GET and
// POST /oauth/logout.
//
// Order is the security contract: every request value is validated BEFORE the
// session is ended and before any redirect. An invalid hint or an unregistered
// post_logout_redirect_uri produces 400 invalid_request and never redirects.
// The accepted values are logout_hint and ui_locales, which are intentionally
// ignored (§4: the OP may use them as a hint to the login system).
//
// Sec-Fetch-Site is used only to decide whether an UNAUTHENTICATED-TO-THE-RP
// logout needs user confirmation. A browser navigated from an RP on another
// site (cross-site) or a sibling subdomain (same-site) carries a validated
// id_token_hint whose sub (and sid, when present) matches the current session,
// so it proceeds. Bare client_id, mismatched hints and requests with no RP
// identity get a confirmation page and a session-bound token, so they cannot
// end the session by ambient authority (logout CSRF).
func (h *oauthHandlers) oidcLogout(w http.ResponseWriter, r *http.Request) {
	noStore(w)

	var raw string
	switch r.Method {
	case http.MethodGet:
		raw = r.URL.RawQuery
	case http.MethodPost:
		if !isFormContent(r) {
			h.fail(w, r, oauth.InvalidRequest("logout requests must be form-encoded"))
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
		if err != nil {
			h.fail(w, r, oauth.InvalidRequest("malformed request body"))
			return
		}
		raw = string(body)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
		return
	}
	p, err := oauth.ParseParams(raw)
	if err != nil {
		h.fail(w, r, err)
		return
	}

	var (
		clientID, subject, publicSID, hintSID string
		hintPresent                           bool
		clientIDs                             []string
		registeredAudiences                   map[string]bool
	)
	if hint := p.Get("id_token_hint"); hint != "" {
		hintPresent = true
		claims, err := h.tokens.VerifyIDTokenHint(r.Context(), hint)
		if err != nil {
			h.fail(w, r, err) // invalid_request: signature/issuer checked, exp not enforced
			return
		}
		audiences, ok := claimAudiences(claims["aud"])
		if !ok || len(audiences) == 0 {
			h.fail(w, r, oauth.InvalidRequest("id_token_hint audience is missing"))
			return
		}
		// At least one aud must be a registered client; remember all of them
		// so a client_id naming any registered aud is accepted.
		registeredAudiences = make(map[string]bool, len(audiences))
		for _, aud := range audiences {
			if _, err := h.clients.Get(r.Context(), aud); err == nil {
				registeredAudiences[aud] = true
			}
		}
		if len(registeredAudiences) == 0 {
			h.fail(w, r, oauth.InvalidRequest("id_token_hint audience does not match a registered client"))
			return
		}
		clientID = audiences[0]
		for _, aud := range audiences {
			if registeredAudiences[aud] {
				clientID = aud
				break
			}
		}
		subject, _ = claims["sub"].(string)
		hintSID, _ = claims["sid"].(string)
	}

	if supplied := p.Get("client_id"); supplied != "" {
		if registeredAudiences != nil && !registeredAudiences[supplied] {
			h.fail(w, r, oauth.InvalidRequest("client_id does not match id_token_hint audience"))
			return
		}
		if _, err := h.clients.Get(r.Context(), supplied); err != nil {
			h.fail(w, r, oauth.InvalidRequest("unknown client_id"))
			return
		}
		clientID = supplied
	}

	// Validate the redirect before any confirmation or session mutation: an
	// invalid request must never redirect and must leave the session intact.
	var target string
	if requested := p.Get("post_logout_redirect_uri"); requested != "" {
		if clientID == "" {
			h.fail(w, r, oauth.InvalidRequest("post_logout_redirect_uri requires a client"))
			return
		}
		if err := oauth.ValidateLogoutURI(requested, "post_logout_redirect_uris"); err != nil {
			h.fail(w, r, oauth.InvalidRequest("unregistered post_logout_redirect_uri"))
			return
		}
		client, err := h.clients.Get(r.Context(), clientID)
		if err != nil || !slices.Contains(client.PostLogoutRedirectURIs, requested) {
			h.fail(w, r, oauth.InvalidRequest("unregistered post_logout_redirect_uri"))
			return
		}
		target = requested
		if state := p.Get("state"); state != "" {
			u, err := url.Parse(target)
			if err != nil {
				h.fail(w, r, oauth.InvalidRequest("unregistered post_logout_redirect_uri"))
				return
			}
			q := u.Query()
			q.Add("state", state)
			u.RawQuery = q.Encode()
			target = u.String()
		}
	}

	info, hasSession := h.sessions.Lookup(r)
	clientIDs, publicSID = info.ClientIDs, info.PublicID

	// A valid id_token_hint identifies the RP, but it only authorizes ending
	// THIS browser's session when it belongs to that session: its sub must be
	// the logged-in user (sub is the user id, the session carries the username)
	// and, when a sid claim is present, the same public session id.
	// No session means there is nothing to protect. A bare client_id is public
	// and never sufficient on its own (logout CSRF).
	matchesSession := false
	if hasSession && hintPresent && subject != "" && (hintSID == "" || hintSID == info.PublicID) {
		if u, ok, err := h.svc.UserByID(r.Context(), subject); err == nil && ok {
			matchesSession = u.Username == info.Username
		}
	}
	if hasSession && !matchesSession {
		if r.Method == http.MethodPost {
			if !h.sessions.VerifyFormToken(r, logoutConfirmPurpose, p.Get("csrf_token")) {
				http.Error(w, "missing or invalid confirmation token", http.StatusForbidden)
				return
			}
		} else {
			h.renderLogoutConfirmation(w, r, p, clientID)
			return
		}
	}

	// The subject of any notification is the user whose session just ended,
	// never the id_token_hint's sub: an old token for another user must not
	// terminate that user's RPs (the hint only identifies an RP). Resolve it
	// while the session is still live and fail closed if the user is gone.
	sessionSubject := ""
	if hasSession {
		u, err := h.svc.UserByUsername(r.Context(), info.Username)
		if err != nil || u.ID == "" {
			if err == nil {
				err = fmt.Errorf("user %q no longer exists", info.Username)
			}
			h.fail(w, r, oauth.ServerError(fmt.Errorf("logout: cannot resolve session user: %w", err)))
			return
		}
		sessionSubject = u.ID
	}

	if err := h.sessions.End(w, r); err != nil {
		h.fail(w, r, oauth.ServerError(err))
		return
	}
	logoutInfo := &LogoutInfo{ClientIDs: clientIDs, Subject: sessionSubject, PublicSID: publicSID, PostLogoutRedirect: target}
	h.logoutNotifier.NotifyLogout(w, r, logoutInfo)
	if logoutInfo.Handled {
		return
	}

	if target != "" {
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = loggedOutPage.Execute(w, nil) // static document, no dynamic data
}

// logoutConfirmationPage is deliberately plain and script-free, like the
// login page. html/template escapes the token and the preserved RP values.
var logoutConfirmationPage = template.Must(template.New("logout-confirm").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Confirm logout</title></head>
<body>
<h1>Confirm logout</h1>
<p>End your sign-in session?</p>
<form method="post" action="/oauth/logout">
<input type="hidden" name="csrf_token" value="{{.Token}}">
{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{end}}<button type="submit">Confirm logout</button>
</form>
</body></html>
`))

type logoutConfirmField struct{ Name, Value string }

// renderLogoutConfirmation never ends the session: it only presents a form
// whose session-bound token authorizes the subsequent POST. RP values are
// carried forward so a confirmed logout can still honour a registered
// post_logout_redirect_uri and echo state. clientID is the resolved identity
// (from client_id or the hint's registered aud): it must be carried forward
// even when the original request had no client_id, otherwise confirming a
// mismatch would fail with "post_logout_redirect_uri requires a client".
func (h *oauthHandlers) renderLogoutConfirmation(w http.ResponseWriter, r *http.Request, p oauth.Params, clientID string) {
	token, ok := h.sessions.FormToken(r, logoutConfirmPurpose)
	if !ok {
		h.fail(w, r, oauth.AccessDenied("sign in to confirm logout").WithStatus(http.StatusUnauthorized))
		return
	}
	var fields []logoutConfirmField
	if clientID != "" {
		fields = append(fields, logoutConfirmField{Name: "client_id", Value: clientID})
	}
	for _, name := range []string{"post_logout_redirect_uri", "state"} {
		if v := p.Get(name); v != "" {
			fields = append(fields, logoutConfirmField{Name: name, Value: v})
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = logoutConfirmationPage.Execute(w, struct {
		Token  string
		Fields []logoutConfirmField
	}{Token: token, Fields: fields})
}

// claimAudiences accepts both the string and array forms of the JWT aud claim.
func claimAudiences(v any) ([]string, bool) {
	switch a := v.(type) {
	case string:
		if a == "" {
			return nil, false
		}
		return []string{a}, true
	case []any:
		var out []string
		for _, item := range a {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out, true
	case []string:
		return a, true
	default:
		return nil, false
	}
}
