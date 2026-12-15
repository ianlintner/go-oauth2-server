package server

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// The approval page is intentionally plain, like the login page: no scripts,
// styles or external resources. html/template escapes every value.
var consentPage = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Authorize application</title></head>
<body>
<h1>Authorize application</h1>
<p>Signed in as <strong>{{.Username}}</strong>.</p>
<p>The application <strong>{{.Client}}</strong> (client ID <code>{{.ClientID}}</code>) is asking for access to your account{{if .Scopes}} with these permissions:{{else}}.{{end}}</p>
{{if .Scopes}}<ul>{{range .Scopes}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Details}}<p>It is also asking for these authorization details:</p>
<pre>{{.Details}}</pre>{{end}}
<form method="post" action="/auth/consent">
<input type="hidden" name="return_query" value="{{.ReturnQuery}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>
</body></html>
`))

type consentView struct {
	Username    string
	Client      string
	ClientID    string
	Scopes      []string
	Details     string
	ReturnQuery string
	CSRF        string
}

// requireApproval is the single gate between a signed-in resource owner and
// code issuance. It reports done=true when it has already written the
// response (a redirect to the approval page, or an error). Only an explicit
// stored approval that covers scope lets the request continue; a missing row
// is never consent. prompts is the request's space-separated prompt set:
// prompt=none forbids any interactive consent, so a missing approval is then
// reported as consent_required (OIDC Core §3.1.2.1) instead of the page, and
// prompt=consent forces the page even when an approval is stored (the request
// must be re-consented; the one-shot strip happens in canonicalQuery for the
// query form and via consentParam for request objects and pushed requests).
//
// OIDC Core §3.1.2.6 also defines interaction_required for "the End-User is
// required to interact with the Authorization Server but prompt was set to
// none". This server has exactly two interactive end-user steps — login and
// consent — and each has its more specific error under prompt=none
// (login_required and consent_required), so interaction_required is never
// reachable here.
func (h *oauthHandlers) requireApproval(w http.ResponseWriter, r *http.Request, user oauth.User, clientID, scope, returnQuery, redirectURI, state string, prompts []string) (done bool) {
	forceConsent := slices.Contains(prompts, "consent")
	ok, err := h.svc.Approved(r.Context(), user.ID, clientID, scope)
	if err != nil {
		h.fail(w, r, err)
		return true
	}
	if ok && !forceConsent {
		return false
	}
	if slices.Contains(prompts, "none") {
		// prompt=none forbids interactive consent: a missing approval is
		// consent_required, delivered exactly like login_required.
		required := oauth.NewError(oauth.Code("consent_required"), "the resource owner has not consented")
		if redirectURI == "" {
			h.fail(w, r, required)
		} else {
			h.redirectError(w, r, redirectURI, state, required)
		}
		return true
	}
	if !h.loginEnabled {
		// The approval page is not mounted, so there is nothing to redirect
		// to: refuse. A trusted redirect_uri gets the OAuth error; a pushed
		// request (redirectURI == "") gets it directly. No code is issued.
		denied := oauth.AccessDenied("no resource owner approval is available")
		if redirectURI == "" {
			h.fail(w, r, denied)
		} else {
			h.redirectError(w, r, redirectURI, state, denied)
		}
		return true
	}
	w.Header().Set("Location", "/auth/consent?return_query="+url.QueryEscape(returnQuery))
	w.WriteHeader(http.StatusFound)
	return true
}

// consentRequest resolves the authorization request carried in a sanitized
// return_query to what the resource owner would approve. A pushed request is
// previewed, never spent; a request object is verified exactly as at the
// authorization endpoint.
func (h *oauthHandlers) consentRequest(ctx context.Context, rq string) (authcode.AuthRequest, error) {
	p, err := oauth.ParseParams(rq)
	if err != nil {
		return authcode.AuthRequest{}, err
	}
	if p.Has("request_uri") {
		if p.Has("request") {
			return authcode.AuthRequest{}, oauth.InvalidRequest("request and request_uri must not both be used")
		}
		return h.svc.PreviewPushed(ctx, p.Get("client_id"), p.Get("request_uri"))
	}
	client, redirectURI, eff, fromObject, err := h.resolveFront(ctx, p)
	if err != nil {
		return authcode.AuthRequest{}, err
	}
	return h.svc.ValidateAuthRequest(client, redirectURI, eff, fromObject)
}

// consentForm renders the approval page for the signed-in resource owner.
func (h *oauthHandlers) consentForm(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	user, loggedIn, err := h.currentUser(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	rq := h.sanitizeReturnQuery(r.URL.Query().Get("return_query"))
	if rq == "" {
		h.fail(w, r, oauth.InvalidRequest("no authorization request to approve"))
		return
	}
	if !loggedIn {
		w.Header().Set("Location", "/auth/login?return_query="+url.QueryEscape(rq))
		w.WriteHeader(http.StatusFound)
		return
	}
	req, err := h.consentRequest(r.Context(), rq)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	client := req.Client
	if err := h.svc.CheckUserScope(user, req.Scope); err != nil {
		h.fail(w, r, err)
		return
	}
	name := client.Name
	if name == "" {
		name = client.ID
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = consentPage.Execute(w, consentView{
		Username: user.Username, Client: name, ClientID: client.ID, Scopes: strings.Fields(req.Scope),
		Details:     prettyDetails(req.AuthorizationDetails),
		ReturnQuery: rq, CSRF: h.sessions.CSRFToken(user.Username, consentPurpose(rq)),
	})
}

// consentPurpose binds an anti-forgery token to the exact authorization
// request shown on the page, so a token minted for one request cannot approve
// another.
func consentPurpose(rq string) string { return "consent|" + rq }

// consentSubmit records the resource owner's decision. The POST must carry the
// anti-forgery token the page was rendered with; the request is re-derived
// server-side from return_query, so what is approved is exactly what was shown.
func (h *oauthHandlers) consentSubmit(w http.ResponseWriter, r *http.Request) {
	noStore(w)
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		http.Error(w, "cross-site approval is not allowed", http.StatusForbidden)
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
	user, loggedIn, err := h.currentUser(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if !loggedIn {
		http.Error(w, "sign in required", http.StatusUnauthorized)
		return
	}
	rq := h.sanitizeReturnQuery(p.Get("return_query"))
	if rq == "" || !h.sessions.VerifyCSRF(user.Username, consentPurpose(rq), p.Get("csrf")) {
		http.Error(w, "invalid approval token", http.StatusForbidden)
		return
	}
	req, err := h.consentRequest(r.Context(), rq)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	client, redirectURI := req.Client, req.RedirectURI
	if err := h.svc.CheckUserScope(user, req.Scope); err != nil {
		h.fail(w, r, err)
		return
	}
	switch p.Get("decision") {
	case "approve":
		if err := h.svc.RecordApproval(r.Context(), user.ID, client.ID, authcode.ApprovalScope(req)); err != nil {
			h.fail(w, r, err)
			return
		}
		// The post-approval continuation carries consentParam so the
		// authorize endpoint knows this flow's consent was just completed and
		// does not re-force prompt=consent (a request object or pushed
		// request cannot have its consent stripped from the carried form).
		w.Header().Set("Location", "/oauth/authorize?"+rq+"&"+consentParam+"=done")
		w.WriteHeader(http.StatusFound)
	case "deny":
		qp, _ := oauth.ParseParams(rq)
		if qp.Has("request_uri") {
			// A pushed request's redirect target is not shown to the user as a
			// redirect; report the refusal here instead of redirecting.
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
		h.redirectError(w, r, redirectURI, req.State, oauth.AccessDenied("the resource owner denied the request"))
	default:
		h.fail(w, r, oauth.InvalidRequest("decision must be approve or deny"))
	}
}

// prettyDetails renders RFC 9396 authorization_details for the approval page.
func prettyDetails(details string) string {
	if details == "" {
		return ""
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(details), "", "  "); err != nil {
		return details
	}
	return buf.String()
}
