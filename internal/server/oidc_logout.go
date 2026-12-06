package server

import (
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
	NotifyLogout(w http.ResponseWriter, r *http.Request, info LogoutInfo)
}

// LogoutInfo is the context a notifier needs after the session ends. ClientIDs
// are only those the session actually issued tokens to (when known).
type LogoutInfo struct {
	ClientIDs []string
	Subject   string
	PublicSID string
}

type noopLogoutNotifier struct{}

func (noopLogoutNotifier) NotifyLogout(http.ResponseWriter, *http.Request, LogoutInfo) {}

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
// id_token_hint or client_id, so it proceeds. A request with no RP identity
// from an untrusted site gets a confirmation page and a session-bound token,
// so it cannot end the session by ambient authority (logout CSRF).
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
		clientID, subject, publicSID string
		clientIDs                    []string
		registeredAudiences          map[string]bool
	)
	if hint := p.Get("id_token_hint"); hint != "" {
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

	// A cross-site/same-site request with no RP identity cannot prove the
	// user asked to log out. Ask them to confirm with a session-bound token
	// instead of ending the session on ambient authority (logout CSRF).
	if clientID == "" {
		site := r.Header.Get("Sec-Fetch-Site")
		if site == "cross-site" || site == "same-site" {
			if r.Method == http.MethodPost {
				if !h.sessions.VerifyFormToken(r, logoutConfirmPurpose, p.Get("csrf_token")) {
					http.Error(w, "missing or invalid confirmation token", http.StatusForbidden)
					return
				}
			} else {
				h.renderLogoutConfirmation(w, r)
				return
			}
		}
	}

	// A post_logout_redirect_uri needs an identified client. The exact string
	// must appear in that client's post_logout_redirect_uris; redirect_uris is
	// deliberately NOT a fallback (Decision log: reference deviation).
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
	if hasSession {
		clientIDs, publicSID = info.ClientIDs, info.PublicID
	}
	if err := h.sessions.End(w, r); err != nil {
		h.fail(w, r, oauth.ServerError(err))
		return
	}
	h.logoutNotifier.NotifyLogout(w, r, LogoutInfo{ClientIDs: clientIDs, Subject: subject, PublicSID: publicSID})

	if target != "" {
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, "<!DOCTYPE html>\n<html><head><title>Logged out</title></head><body><p>logged out</p></body></html>\n")
}

// logoutConfirmationPage is deliberately plain and script-free, like the
// login page. html/template escapes the token.
var logoutConfirmationPage = template.Must(template.New("logout-confirm").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Confirm logout</title></head>
<body>
<h1>Confirm logout</h1>
<p>End your sign-in session?</p>
<form method="post" action="/oauth/logout">
<input type="hidden" name="csrf_token" value="{{.Token}}">
<button type="submit">Confirm logout</button>
</form>
</body></html>
`))

// renderLogoutConfirmation never ends the session: it only presents a form
// whose session-bound token authorizes the subsequent same-origin POST.
func (h *oauthHandlers) renderLogoutConfirmation(w http.ResponseWriter, r *http.Request) {
	token, ok := h.sessions.FormToken(r, logoutConfirmPurpose)
	if !ok {
		h.fail(w, r, oauth.AccessDenied("sign in to confirm logout").WithStatus(http.StatusUnauthorized))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = logoutConfirmationPage.Execute(w, struct{ Token string }{Token: token})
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
