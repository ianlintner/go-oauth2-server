package server

import (
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// The login page is intentionally plain: no scripts, styles or external
// resources (the CSP forbids them). html/template escapes every value.
var loginPage = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign in</title></head>
<body>
<h1>Sign in</h1>
{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}
<form method="post" action="/auth/login">
<input type="hidden" name="return_query" value="{{.ReturnQuery}}">
<label>Username <input name="username" autocomplete="username" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<button type="submit">Sign in</button>
</form>
</body></html>
`))

type loginView struct {
	ReturnQuery string
	Error       string
}

func (h *oauthHandlers) renderLogin(w http.ResponseWriter, status int, returnQuery, msg string) {
	noStore(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = loginPage.Execute(w, loginView{ReturnQuery: returnQuery, Error: msg})
}

// PendingReturnCookie carries the sanitized post-login return query through the
// login round trip for clients that post credentials directly (the runner does
// not echo the login form's hidden return_query). Reusing the session cookie
// name keeps it HttpOnly/Secure/SameSite-consistent and scoped to the login.
const pendingReturnCookie = "oauth2_return"

const pendingReturnTTL = 15 * time.Minute

// setPendingReturnCookie seals the (already sanitized) return query into an
// HttpOnly cookie the login form handler can read back. An empty query clears
// any prior value. The cookie is built field-by-field (not as a struct literal)
// so the Secure flag is auditable as deployment-following.
func (h *oauthHandlers) setPendingReturnCookie(w http.ResponseWriter, rq string) {
	maxAge := -1
	expires := time.Unix(0, 0)
	value := ""
	if rq != "" {
		value = h.sessions.ReturnToken(rq)
		maxAge = int(pendingReturnTTL / time.Second)
		expires = h.clock.Now().Add(pendingReturnTTL)
	}
	// #nosec G124 -- Secure follows the deployment (sessions.Secure()); plain
	// HTTP in conformance test mode, Secure in production.
	var c http.Cookie
	c.Name = pendingReturnCookie
	c.Value = value
	c.Path = "/"
	c.MaxAge = maxAge
	c.Expires = expires
	c.HttpOnly = true
	c.Secure = h.sessions.Secure()
	c.SameSite = http.SameSiteLaxMode
	http.SetCookie(w, &c)
}

// pendingReturnQuery recovers a sanitized return query from the pending-return
// cookie set when the browser was sent to log in, or "" when absent/invalid.
func (h *oauthHandlers) pendingReturnQuery(r *http.Request) string {
	c, err := r.Cookie(pendingReturnCookie)
	if err != nil {
		return ""
	}
	rq, ok := h.sessions.VerifyReturnToken(c.Value)
	if !ok {
		return ""
	}
	return rq
}

// loginForm serves the test-mode login form. return_query is carried only if
// it is a well-formed authorization query.
func (h *oauthHandlers) loginForm(w http.ResponseWriter, r *http.Request) {
	h.renderLogin(w, http.StatusOK, h.sanitizeReturnQuery(r.URL.Query().Get("return_query")), "")
}

// loginSubmit authenticates the resource owner and sets the session cookie.
// When return_query is present the browser is sent back to the authorization
// endpoint at the fixed local path /oauth/authorize, so the value can never
// steer a redirect to another origin.
func (h *oauthHandlers) loginSubmit(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	// Login CSRF: a cross-site POST would sign the victim in as the attacker.
	// Browsers announce the initiator; refuse anything but a same-origin (or
	// user-initiated) request. Non-browser clients send no such header.
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		http.Error(w, "cross-site login is not allowed", http.StatusForbidden)
		return
	}
	if !isFormContent(r) {
		h.fail(w, r, oauth.InvalidRequest("content type must be application/x-www-form-urlencoded"))
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		h.fail(w, r, oauth.InvalidRequest("request body is unreadable or too large"))
		return
	}
	p, err := oauth.ParseParams(string(body))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	rq := h.sanitizeReturnQuery(p.Get("return_query"))
	if rq == "" {
		// The browser form echoes return_query; a direct client (the
		// conformance runner) posts only credentials. Recover the query the
		// authorize endpoint left in the pending-return cookie so the
		// post-login continuation can carry max_age and its proof.
		rq = h.pendingReturnQuery(r)
	}

	// The source is the connection's peer address only: no forwarded header
	// is trusted to identify the caller.
	source, _, splitErr := net.SplitHostPort(r.RemoteAddr)
	if splitErr != nil {
		source = r.RemoteAddr
	}
	user, err := h.svc.AuthenticateUserFrom(r.Context(), source, p.Get("username"), p.Get("password"))
	var oe *oauth.Error
	switch {
	case errors.As(err, &oe) && oe.Code == oauth.CodeTemporarilyUnavailable:
		h.renderLogin(w, http.StatusTooManyRequests, rq, "Too many attempts. Try again later.")
		return
	case errors.Is(err, authcode.ErrInvalidCredentials):
		if h.metrics != nil {
			h.metrics.RecordFailedAuthentication()
		}
		h.renderLogin(w, http.StatusForbidden, rq, "Invalid username or password.")
		return
	case err != nil:
		h.fail(w, r, err)
		return
	}

	// Conformance-only ACR selection (RFC 9470 §2): the login form may name an
	// acr. It is honored only in conformance mode (loginEnabled), and only
	// against the seeded user's persisted acr_levels — NEVER silently falling
	// back to a default, and never honored in a production deployment where
	// the form is untrusted. An invalid or unlisted acr refuses the login with
	// a 302 back to the login page, preserving a valid return_query.
	acr := p.Get("acr")
	if !h.loginEnabled {
		// Outside conformance mode the login form is untrusted: an acr is
		// never honored, so the session records none.
		acr = ""
	}
	if h.loginEnabled && acr != "" {
		listed := false
		for _, lvl := range user.ACRLevels {
			if lvl == acr {
				listed = true
				break
			}
		}
		if !listed {
			q := url.Values{}
			if rq != "" {
				q.Set("return_query", rq)
			}
			q.Set("error", "the requested acr is not available for this user")
			w.Header().Set("Location", "/auth/login?"+q.Encode())
			w.WriteHeader(http.StatusFound)
			return
		}
	}

	info, err := h.sessions.IssueWithACR(r.Context(), w, user.Username, user.PasswordHash, acr)
	if err != nil {
		h.fail(w, r, oauth.ServerError(err))
		return
	}
	if rq != "" {
		// If this login satisfied a re-authentication demand (the carried
		// query holds a _reauth proof), bind the demand to this exact new
		// session and to the exact request the demand named when it was
		// minted — the proof itself carries the signed fingerprint, so a
		// changed request cannot receive a valid binding. The
		// post-login authorize recognizes it as the re-authentication and no
		// other session or request can stand in.
		if tok := fromParams(rq, reauthParam); tok != "" {
			if nonce, requestID, ok := h.sessions.ParseReauthProof(tok); ok {
				switch err := h.svc.ConsumeReauthDemand(r.Context(), h.sessions.ReauthDemandHash(nonce)); {
				case err == nil:
					rq = replaceReauth(rq, h.sessions.ReauthBinding(nonce, info, requestID))
				case errors.Is(err, oauth.ErrAlreadyConsumed):
					rq = stripParam(rq, reauthParam)
				default:
					h.fail(w, r, oauth.ServerError(err))
					return
				}
			} else {
				rq = stripParam(rq, reauthParam)
			}
		}
		// The pending return query has been consumed into this redirect; drop
		// the cookie so a later bare login cannot replay a stale authorization.
		h.setPendingReturnCookie(w, "")
		w.Header().Set("Location", "/oauth/authorize?"+rq)
		w.WriteHeader(http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "Signed in.\n")
}

// logout ends the caller's session: the server-side record is revoked, so the
// cookie value stops working even if a copy exists elsewhere, and the cookie is
// cleared in the browser. It is idempotent.
func (h *oauthHandlers) logout(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		http.Error(w, "cross-site logout is not allowed", http.StatusForbidden)
		return
	}
	if err := h.sessions.End(w, r); err != nil {
		h.fail(w, r, oauth.ServerError(err))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, "Signed out.\n")
}

// sanitizeReturnQuery returns the canonical form of a carried authorization
// query, or "" when it is absent, malformed or contains a duplicated parameter.
func (h *oauthHandlers) sanitizeReturnQuery(raw string) string {
	if raw == "" || len(raw) > maxBodyBytes {
		return ""
	}
	p, err := oauth.ParseParamsWithRepeats(raw, "resource")
	if err != nil {
		return ""
	}
	return canonicalQuery(p)
}
