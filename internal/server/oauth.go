package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/dpop"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/observability"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// maxBodyBytes bounds every request body this package reads. OAuth form
// bodies are a few hundred bytes; the limit only stops memory exhaustion.
const maxBodyBytes = 64 << 10

type oauthHandlers struct {
	svc                 *authcode.Service
	sessions            *session.Manager
	tokens              *token.Service
	dpop                *dpop.Verifier
	nonces              *dpop.NonceSource // nil: nonces off
	nonceResources      bool
	issuer              string
	mtlsEnabled         bool
	loginEnabled        bool
	registrationScopes  []string
	registrationEnabled bool
	logoutEnabled       bool
	clients             oauth.ClientRepository
	logoutNotifier      LogoutNotifier
	clock               oauth.Clock
	log                 *slog.Logger
	metrics             *observability.Metrics // nil: failed-auth counter off
}

func newOAuthHandlers(d Deps) *oauthHandlers {
	lg := d.Logger
	if lg == nil {
		lg = slog.Default()
	}
	h := &oauthHandlers{svc: d.Service, sessions: d.Sessions, tokens: d.Tokens, dpop: d.DPoP, issuer: d.Issuer, mtlsEnabled: d.MTLSBaseURL != "", loginEnabled: d.Conformance, registrationScopes: d.RegistrationScopes, registrationEnabled: d.RegistrationEnabled, clients: d.Clients, logoutEnabled: d.Conformance && d.Clients != nil && d.Tokens != nil, clock: d.Clock, log: lg, metrics: d.Metrics}
	if h.clock == nil {
		h.clock = oauth.SystemClock{}
	}
	newBroadcaster := func() *LogoutBroadcaster {
		return &LogoutBroadcaster{Clients: h.clients, Tokens: h.tokens, Issuer: h.issuer, Logger: d.Logger, HTTPClient: d.LogoutHTTPClient}
	}
	if d.LogoutNotifier != nil {
		h.logoutNotifier = d.LogoutNotifier
	} else if h.logoutEnabled && d.Logger != nil {
		h.logoutNotifier = newBroadcaster()
	} else if h.logoutEnabled {
		// With no configured logger, still notify: failures are silent but
		// never block logout. Production supplies a logger.
		h.logoutNotifier = newBroadcaster()
	} else {
		h.logoutNotifier = noopLogoutNotifier{}
	}
	if d.DPoP != nil {
		h.nonces, h.nonceResources = d.DPoPNonces, d.DPoPNonces != nil && d.DPoPNonceResources
	}
	return h
}

// fail logs the internal cause of a server_error and writes the typed error.
func (h *oauthHandlers) fail(w http.ResponseWriter, r *http.Request, err error) {
	e := oauth.AsError(err)
	if e != nil && e.Code == oauth.CodeServerError {
		h.log.ErrorContext(r.Context(), "oauth request failed", "path", r.URL.Path, "error", e.Cause)
	}
	// Every invalid_client is a rejected client authentication: token,
	// introspection, revocation, PAR and the front channel alike. Count it
	// here, once, at the single HTTP boundary where the error is emitted.
	if e != nil && e.Code == oauth.CodeInvalidClient && h.metrics != nil {
		h.metrics.RecordFailedAuthentication()
	}
	WriteError(w, err)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

// ---- GET /oauth/authorize ----

// authorize implements the authorization endpoint (RFC 6749 §3.1, §4.1.1).
//
// Order matters and is the security contract of this handler:
//
//  1. The query is parsed with duplicate rejection before any value is read.
//  2. Client and redirect URI are validated; failures here are shown to the
//     resource owner and NEVER redirected (RFC 6749 §4.1.2.1).
//  3. Remaining request errors are redirected with state and iss (RFC 9207).
//  4. Only then is the resource owner authenticated and a code issued.
func (h *oauthHandlers) authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	noStore(w)

	p, err := oauth.ParseParams(r.URL.RawQuery)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if p.Has("request_uri") {
		h.authorizePushed(w, r, p)
		return
	}
	client, redirectURI, eff, fromObject, err := h.resolveFront(r.Context(), p)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	req, err := h.svc.ValidateAuthRequest(client, redirectURI, eff, fromObject)
	if err != nil {
		h.redirectError(w, r, redirectURI, eff.Get("state"), err)
		return
	}

	info, user, loggedIn, err := h.currentSession(r)
	if err != nil {
		h.redirectError(w, r, redirectURI, req.State, err)
		return
	}
	// prompt (OIDC Core §3.1.2.1). prompt=login forces re-authentication even
	// with a live session; a request object's prompt cannot be stripped from
	// the carried signed object without looping, so only the query form is
	// honored.
	prompts := strings.Fields(eff.Get("prompt"))
	if loggedIn && !fromObject && slices.Contains(prompts, "login") && h.loginEnabled {
		loggedIn = false
	}
	// max_age (OIDC Core §3.1.2.1). Re-authenticate a session whose auth time
	// is unknown (zero), in the future, older than max_age, or — because
	// max_age=0 is equivalent to prompt=login — any session that was not
	// authenticated within this flow (bound by a signed re-authentication
	// proof carried through the login round trip). The re-auth demand is
	// signed into the return query so the post-login continuation is not
	// mistaken for a fresh pre-existing session.
	reauth := h.reauthNotBefore(p.Get(reauthParam))
	if loggedIn && req.HasMaxAge && h.maxAgeReauthRequired(info.AuthTime, req.MaxAge, reauth, !reauth.IsZero()) {
		loggedIn = false
	}
	if !loggedIn {
		// prompt=none must never show a login page: report login_required to
		// the validated redirect URI with state (OIDC Core §3.1.2.6).
		if slices.Contains(prompts, "none") {
			h.redirectError(w, r, redirectURI, req.State, oauth.NewError(oauth.Code("login_required"), "the resource owner is not authenticated"))
			return
		}
		if !h.loginEnabled {
			h.redirectError(w, r, redirectURI, req.State,
				oauth.AccessDenied("no resource owner login is available"))
			return
		}
		h.redirectToLogin(w, p, req.HasMaxAge)
		return
	}

	if err := h.svc.CheckUserScope(user, req.Scope); err != nil {
		h.redirectError(w, r, redirectURI, req.State, err)
		return
	}
	// No code exists until the resource owner has approved this client for
	// this scope (a stored approval, or the approval page).
	if h.requireApproval(w, r, user, req.Client.ID, authcode.ApprovalScope(req), canonicalQuery(p), redirectURI, req.State) {
		return
	}

	req.SessionID = info.RecordID
	req.AuthTime = info.AuthTime
	code, err := h.svc.IssueCode(r.Context(), req, user.ID)
	if err != nil {
		h.redirectError(w, r, redirectURI, req.State, err)
		return
	}
	h.redirect(w, redirectURI, url.Values{"code": {code}, "state": nonEmpty(req.State), "iss": {h.issuer}})
}

// resolveFront performs the non-redirectable checks of a front-channel
// authorization request. A request object passed by value is verified first
// and its claims replace every other query parameter (RFC 9101 §6.3); the
// returned parameters are the ones the request must be processed with, and
// fromObject reports that they came from a verified request object.
func (h *oauthHandlers) resolveFront(ctx context.Context, p oauth.Params) (client oauth.Client, redirectURI string, eff oauth.Params, fromObject bool, err error) {
	eff = p
	if p.Has("request") {
		if eff, err = h.svc.RequestObjectParams(ctx, p); err != nil {
			return oauth.Client{}, "", oauth.Params{}, false, err
		}
		fromObject = true
	}
	client, redirectURI, err = h.svc.ResolveClient(ctx, eff)
	if err != nil {
		return oauth.Client{}, "", oauth.Params{}, false, err
	}
	return client, redirectURI, eff, fromObject, nil
}

// authorizePushed handles /oauth/authorize?client_id=..&request_uri=.. (RFC
// 9126 §4). Every failure is shown to the resource owner, never redirected:
// the pushed redirect URI is untrusted until the request is proven to belong
// to the presenting client. The request is spent only once a resource owner
// is signed in, so the login detour does not burn it.
func (h *oauthHandlers) authorizePushed(w http.ResponseWriter, r *http.Request, p oauth.Params) {
	if p.Has("request") {
		h.fail(w, r, oauth.InvalidRequest("request and request_uri must not both be used"))
		return
	}
	clientID, requestURI := p.Get("client_id"), p.Get("request_uri")
	if err := h.svc.CheckPushed(r.Context(), clientID, requestURI); err != nil {
		h.fail(w, r, err)
		return
	}
	// Preview the pushed request without spending it so the max_age bound is
	// known before the login decision: a stale session must re-authenticate.
	pre, err := h.svc.PreviewPushed(r.Context(), clientID, requestURI)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	info, user, loggedIn, err := h.currentSession(r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// max_age (OIDC Core §3.1.2.1): enforce the elapsed bound against the
	// session's auth time exactly as the front channel does, and bind a fresh
	// login to this flow with the same signed re-authentication proof. Push
	// time alone never satisfies max_age (a session created after the push but
	// unrelated to this flow is still subject to the elapsed bound).
	reauth := h.reauthNotBefore(p.Get(reauthParam))
	if loggedIn && pre.HasMaxAge && h.maxAgeReauthRequired(info.AuthTime, pre.MaxAge, reauth, !reauth.IsZero()) {
		loggedIn = false
	}
	if !loggedIn {
		// prompt=none must never lead to an interactive login: report
		// login_required to the pushed request's (now-trusted) redirect URI
		// with state and iss (OIDC Core §3.1.2.6). The pushed prompt is
		// preserved end-to-end so it is honoured here.
		if slices.Contains(strings.Fields(pre.Prompt), "none") {
			h.redirectError(w, r, pre.RedirectURI, pre.State, oauth.NewError(oauth.Code("login_required"), "the resource owner is not authenticated"))
			return
		}
		if !h.loginEnabled {
			h.fail(w, r, oauth.AccessDenied("no resource owner login is available"))
			return
		}
		h.redirectToLogin(w, p, pre.HasMaxAge)
		return
	}
	// Approval is decided before the request is spent, so the approval detour
	// does not burn it either.
	if err := h.svc.CheckUserScope(user, pre.Scope); err != nil {
		h.fail(w, r, err)
		return
	}
	if h.requireApproval(w, r, user, pre.Client.ID, authcode.ApprovalScope(pre), url.Values{"client_id": {clientID}, "request_uri": {requestURI}}.Encode(), "", "") {
		return
	}
	req, err := h.svc.RedeemPushed(r.Context(), clientID, requestURI)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	req.SessionID = info.RecordID
	req.AuthTime = info.AuthTime
	code, err := h.svc.IssueCode(r.Context(), req, user.ID)
	if err != nil {
		h.redirectError(w, r, req.RedirectURI, req.State, err)
		return
	}
	h.redirect(w, req.RedirectURI, url.Values{"code": {code}, "state": nonEmpty(req.State), "iss": {h.issuer}})
}

// currentSession resolves the request to its live session info and user. A
// missing, forged, expired, revoked, stale (user deleted) or
// credential-superseded (password changed since login) session is simply "not
// logged in". The returned Info is the single authoritative lookup: callers
// carry its RecordID/AuthTime onto the code and never re-lookup, so a
// transient store failure after here cannot silently degrade to a sessionless
// (auth_time-less) code.
func (h *oauthHandlers) currentSession(r *http.Request) (info session.Info, u oauth.User, ok bool, err error) {
	info, ok = h.sessions.Lookup(r)
	if !ok {
		return session.Info{}, oauth.User{}, false, nil
	}
	u, err = h.svc.UserByUsername(r.Context(), info.Username)
	switch {
	case errors.Is(err, authcode.ErrInvalidCredentials):
		return session.Info{}, oauth.User{}, false, nil
	case err != nil:
		return session.Info{}, oauth.User{}, false, err
	}
	if !h.sessions.CredentialCurrent(info, u.PasswordHash) {
		return session.Info{}, oauth.User{}, false, nil
	}
	return info, u, true, nil
}

// currentUser resolves the session cookie to a user (the session Info is
// discarded; use currentSession where AuthTime/RecordID are needed).
func (h *oauthHandlers) currentUser(r *http.Request) (u oauth.User, ok bool, err error) {
	_, u, ok, err = h.currentSession(r)
	return u, ok, err
}

// reauthParam carries a signed re-authentication proof through the login round
// trip. It is an internal parameter (never part of any OAuth contract) whose
// only effect is to let the post-login authorization request recognise the
// login it just demanded; an absent, forged or stale value simply falls back
// to the ordinary max_age elapsed check.
const reauthParam = "_reauth"

// reauthNotBefore verifies the re-authentication proof carried on a request
// and returns its notBefore bound, or the zero time when absent/invalid.
func (h *oauthHandlers) reauthNotBefore(token string) time.Time {
	t, ok := h.sessions.VerifyReauthProof(token)
	if !ok {
		return time.Time{}
	}
	return t
}

// maxAgeReauthRequired reports whether a session authenticated at authTime must
// re-authenticate for a max_age request (OIDC Core §3.1.2.1). hadReauth
// reports that the request carried a valid re-authentication proof. Re-auth is
// required when:
//   - authTime is unknown (zero) — the record predates auth-time tracking;
//   - authTime is in the future — clock skew, still unproven;
//   - max_age=0 (equivalent to prompt=login) — unless the session was
//     authenticated within this flow, bound by the signed proof; or
//   - elapsed seconds exceed max_age.
func (h *oauthHandlers) maxAgeReauthRequired(authTime time.Time, maxAge int64, reauth time.Time, hadReauth bool) bool {
	if authTime.IsZero() {
		return true
	}
	now := h.clock.Now()
	if authTime.After(now) {
		return true
	}
	// A session authenticated at or after the re-authentication this flow
	// demanded is the active re-authentication: it satisfies the bound even at
	// max_age=0, where the second-granularity elapsed comparison would
	// otherwise keep tripping the login detour.
	if hadReauth && !authTime.Before(reauth) {
		return false
	}
	if maxAge == 0 {
		// max_age=0 ≡ prompt=login: without a verified in-flow re-authentication
		// a pre-existing session must re-authenticate regardless of age.
		return true
	}
	return now.Unix()-authTime.Unix() > maxAge
}

// redirectToLogin sends the browser to the login form carrying the request.
// When the request demanded max_age the freshly-completed login must be
// recognised as the re-authentication, so a signed proof is minted now and
// appended to the carried query. The carried query is also sealed into a
// short-lived cookie: non-browser clients (the conformance runner) post
// credentials to the login form without echoing the return_query field, so the
// login handler recovers it from this cookie to direct the post-login
// authorization continuation.
func (h *oauthHandlers) redirectToLogin(w http.ResponseWriter, p oauth.Params, hasMaxAge bool) {
	rq := canonicalQuery(p)
	if hasMaxAge {
		proof := h.sessions.ReauthProof(h.clock.Now())
		if rq != "" {
			rq += "&"
		}
		rq += reauthParam + "=" + url.QueryEscape(proof)
	}
	h.setPendingReturnCookie(w, rq)
	w.Header().Set("Location", "/auth/login?return_query="+url.QueryEscape(rq))
	w.WriteHeader(http.StatusFound)
}

// redirectError delivers an error to the validated redirect URI. state is
// echoed and iss attached so the client can detect mix-up attacks (RFC 9207 §2).
func (h *oauthHandlers) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state string, err error) {
	e := oauth.AsError(err)
	if e.Code == oauth.CodeServerError {
		h.log.ErrorContext(r.Context(), "authorization request failed", "error", e.Cause)
	}
	v := url.Values{"error": {string(e.Code)}, "iss": {h.issuer}}
	if d := sanitizeDescription(e.Description); d != "" {
		v.Set("error_description", d)
	}
	if state != "" {
		v.Set("state", state)
	}
	h.redirect(w, redirectURI, v)
}

// redirect sends the browser to target with params appended to the target's
// existing query (a registered redirect URI may carry one, RFC 6749 §3.1.2).
func (h *oauthHandlers) redirect(w http.ResponseWriter, target string, params url.Values) {
	loc := target
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	loc += sep + params.Encode()
	w.Header().Set("Location", loc)
	w.WriteHeader(http.StatusFound)
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// canonicalQuery re-encodes parsed parameters so a value carried through the
// login round trip is a well-formed query string, never attacker-chosen raw
// bytes. Encoding sorts keys, which the authorize endpoint does not care about.
func canonicalQuery(p oauth.Params) string {
	v := url.Values{}
	for _, name := range authorizeParamNames {
		if !p.Has(name) {
			continue
		}
		val := p.Get(name)
		switch name {
		case "prompt":
			// prompt=login is one-shot: carrying it would force the user to
			// authenticate again after every login (OIDC Core §3.1.2.1).
			val = strings.Join(slices.DeleteFunc(strings.Fields(val), func(x string) bool { return x == "login" }), " ")
			if val == "" {
				continue
			}
		}
		v.Set(name, val)
	}
	return v.Encode()
}

// authorizeParamNames is the set of authorization request parameters this
// server understands; anything else is not carried across the login. max_age
// is deliberately carried (not stripped): the freshness requirement must
// survive the round trip so a replayed query cannot mint a token for a stale
// session, and a signed re-authentication proof (reauthParam) marks the
// continuation that the fresh login satisfies it.
var authorizeParamNames = []string{
	"response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
	"code_challenge", "code_challenge_method", "request", "request_uri", "resource",
	"authorization_details", "prompt", "max_age", reauthParam,
}

// ---- POST /oauth/token ----

// token implements the token endpoint (RFC 6749 §3.2). Parameters come from
// the form body only; a query string, a non-form content type, an oversized
// body or any duplicated parameter is rejected before values are read, so a
// malformed request can never consume a code.
func (h *oauthHandlers) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	// Every token response, success or error, hands the client a fresh nonce
	// for its next proof (RFC 9449 §8.2).
	h.setNonce(w)
	if r.URL.RawQuery != "" {
		h.fail(w, r, oauth.InvalidRequest("token request parameters must be in the request body"))
		return
	}
	if !isFormContent(r) {
		h.fail(w, r, oauth.InvalidRequest("content type must be application/x-www-form-urlencoded"))
		return
	}
	if len(r.Header.Values("Authorization")) > 1 {
		h.fail(w, r, oauth.InvalidRequest("multiple Authorization headers"))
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

	ctx, err := h.withTokenEndpointProof(r.Context(), r)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	tok, err := h.svc.Token(ctx, r.Header.Get("Authorization"), p)
	if err != nil {
		// A rejected refresh credential is a failed authentication. Other
		// invalid_grant causes (code replay, expiring device code) are not
		// authentication failures and must not inflate this counter.
		if oe := oauth.AsError(err); oe != nil && oe.Code == oauth.CodeInvalidGrant &&
			p.Get("grant_type") == "refresh_token" && h.metrics != nil {
			h.metrics.RecordFailedAuthentication()
		}
		h.fail(w, r, err)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "application/json")
	noStore(w)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(tok)
}

func isFormContent(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "application/x-www-form-urlencoded"
}

// ---- GET /.well-known/oauth-authorization-server ----

// metadata publishes RFC 8414 authorization server metadata. The issuer is the
// exact configured value, the same one placed in every RFC 9207 iss parameter.
func (h *oauthHandlers) metadata(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.metadataDoc())
}

// openidConfiguration publishes OIDC Discovery 1.0 provider metadata: the RFC
// 8414 document plus the members OIDC Discovery §3 requires of a provider.
func (h *oauthHandlers) openidConfiguration(w http.ResponseWriter, _ *http.Request) {
	doc := h.metadataDoc()
	doc["subject_types_supported"] = []string{"public"}
	doc["id_token_signing_alg_values_supported"] = []string{"RS256"}
	doc["scopes_supported"] = []string{"openid", "read"}
	doc["claims_supported"] = []string{"iss", "sub", "aud", "iat", "exp", "nonce", "auth_time"}
	if h.logoutEnabled {
		doc["end_session_endpoint"] = strings.TrimRight(h.issuer, "/") + "/oauth/logout"
		// OIDC Front-Channel Logout 1.0 §4 and Back-Channel Logout 1.0 §5.
		doc["frontchannel_logout_supported"] = true
		doc["frontchannel_logout_session_supported"] = true
		doc["backchannel_logout_supported"] = true
		doc["backchannel_logout_session_supported"] = true
	}
	writeJSON(w, http.StatusOK, doc)
}

func (h *oauthHandlers) metadataDoc() map[string]any {
	base := strings.TrimRight(h.issuer, "/")
	doc := map[string]any{
		"issuer":                                         h.issuer,
		"authorization_endpoint":                         base + "/oauth/authorize",
		"token_endpoint":                                 base + "/oauth/token",
		"userinfo_endpoint":                              base + "/oauth/userinfo",
		"introspection_endpoint":                         base + "/oauth/introspect",
		"revocation_endpoint":                            base + "/oauth/revoke",
		"jwks_uri":                                       base + "/.well-known/jwks.json",
		"response_types_supported":                       []string{"code"},
		"grant_types_supported":                          []string{authcode.GrantAuthorizationCode, authcode.GrantRefreshToken, authcode.GrantClientCredentials, authcode.GrantJWTBearer},
		"code_challenge_methods_supported":               []string{oauth.MethodS256},
		"token_endpoint_auth_methods_supported":          []string{authcode.MethodBasic, authcode.MethodPost, authcode.MethodPrivateKeyJWT, authcode.MethodClientSecretJWT, "none"},
		"introspection_endpoint_auth_methods_supported":  []string{authcode.MethodBasic, authcode.MethodPost},
		"revocation_endpoint_auth_methods_supported":     []string{authcode.MethodBasic, authcode.MethodPost, "none"},
		"authorization_response_iss_parameter_supported": true,
		"pushed_authorization_request_endpoint":          base + "/oauth/par",
		// RFC 9101 §10.1 / RFC 9126 §5 and RFC 9396 §10.
		"request_parameter_supported":                 true,
		"request_uri_parameter_supported":             true,
		"require_request_uri_registration":            true,
		"request_object_signing_alg_values_supported": authcode.RequestObjectSigningAlgs(),
		"require_signed_request_object":               h.svc.RequireSignedRequestObject(),
		"authorization_details_types_supported":       h.svc.AuthorizationDetailsTypes(),
	}
	if h.tokens != nil {
		// RFC 8693 exchange validates tokens through the token service, so it
		// is served (and therefore advertised) only when that is wired.
		doc["grant_types_supported"] = append(doc["grant_types_supported"].([]string), authcode.GrantTokenExchange)
	}
	if h.loginEnabled {
		doc["device_authorization_endpoint"] = base + "/oauth/device_authorization"
		doc["grant_types_supported"] = append(doc["grant_types_supported"].([]string), authcode.GrantDeviceCode)
	}
	if h.registrationEnabled {
		doc["registration_endpoint"] = base + "/connect/register"
	}
	if h.dpop != nil {
		doc["dpop_signing_alg_values_supported"] = dpopAlgs()
	}
	if h.mtlsEnabled {
		// RFC 8705 §2.1.1 / §3.3: advertised only when the native mTLS
		// listener that can actually authenticate such clients is running.
		for _, k := range []string{"token_endpoint_auth_methods_supported", "introspection_endpoint_auth_methods_supported", "revocation_endpoint_auth_methods_supported"} {
			doc[k] = append(doc[k].([]string), oauth.MethodTLSClientAuth)
		}
		doc["tls_client_certificate_bound_access_tokens"] = true
	}
	return doc
}
