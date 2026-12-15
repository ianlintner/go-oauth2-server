package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"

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
	// prompt (OIDC Core §3.1.2.1). The validated prompt set is what this
	// presentation must still satisfy. Each interactive prompt is consumed by
	// exactly the interaction that satisfies it; the carried query drops that
	// prompt so it is not re-forced on the continuation.
	prompts := newPromptSet(eff.Get("prompt"))
	// prompt=login/select_account force re-authentication even with a live
	// session. The only transport that cannot honour login is a by-value
	// request object, whose signed contents the login detour cannot strip
	// without a loop (task scope §4 exempts that one case); select_account is
	// honoured everywhere. When login is disabled the re-authentication cannot
	// be satisfied, so the request is refused below (access_denied) rather
	// than silently issuing a code that skips the demanded re-auth. A verified
	// re-authentication binding proves this exact session was created by the
	// login this flow just demanded, so a re-auth that already happened is not
	// demanded again (needed because a pushed/object prompt cannot be stripped).
	reauthSatisfied := h.sessions.VerifyReauthBinding(p.Get(reauthParam), info, reauthRequestID(p))
	if loggedIn && !(fromObject && prompts.login) && prompts.requiresLogin() && !reauthSatisfied {
		loggedIn = false
	}
	// max_age (OIDC Core §3.1.2.1). A session whose auth time is unknown
	// (zero), in the future, or older than max_age must re-authenticate. A
	// verified re-authentication binding (reauthParam) proves that this exact
	// session was created by the login this flow demanded; it is honoured only
	// for max_age=0 (which is otherwise equivalent to prompt=login and would
	// loop at second granularity) — a positive max_age is always re-checked
	// against the clock right here, so delayed consent cannot mint a stale code.
	if loggedIn && req.HasMaxAge && h.maxAgeReauthRequired(info, req.MaxAge, p) {
		loggedIn = false
	}
	if !loggedIn {
		// prompt=none must never show a login page: report login_required to
		// the validated redirect URI with state (OIDC Core §3.1.2.6).
		if prompts.none {
			h.redirectError(w, r, redirectURI, req.State, oauth.NewError(oauth.Code("login_required"), "the resource owner is not authenticated"))
			return
		}
		if !h.loginEnabled {
			h.redirectError(w, r, redirectURI, req.State,
				oauth.AccessDenied("no resource owner login is available"))
			return
		}
		h.redirectToLogin(w, p, req.HasMaxAge, prompts)
		return
	}

	if err := h.svc.CheckUserScope(user, req.Scope); err != nil {
		h.redirectError(w, r, redirectURI, req.State, err)
		return
	}
	// No code exists until the resource owner has approved this client for
	// this scope (a stored approval, or the approval page). The consent
	// decision also consumes prompt=consent exactly once via the server-signed
	// single-use binding the approve action returns.
	forceConsent := prompts.consent && !h.consentDone(p, info)
	if h.requireApproval(w, r, info, user, req.Client.ID, authcode.ApprovalScope(req), canonicalQuery(p), redirectURI, req.State, prompts, forceConsent, reauthRequestID(p)) {
		return
	}

	req.SessionID = info.RecordID
	req.AuthTime = info.AuthTime
	if h.spendReauth(w, r, p, req, redirectURI) {
		return
	}
	// A verified consent-completion binding is single-use: consume it at the
	// moment the code is issued, so a replayed continuation cannot mint a
	// second code from the same consent.
	if h.spendConsent(w, r, p, req, redirectURI, info) {
		return
	}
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
	// The pushed request's validated prompt set. prompt=none is honoured here;
	// login/select_account force re-authentication just as on the front
	// channel (task scope §4: the pushed prompt is preserved end-to-end and
	// honoured, never ignored).
	prompts := newPromptSet(pre.Prompt)
	// max_age (OIDC Core §3.1.2.1): enforce the elapsed bound against the
	// session's auth time exactly as the front channel does, and bind a fresh
	// login to this flow with the same signed re-authentication binding. Push
	// time alone never satisfies max_age (a session created after the push but
	// unrelated to this flow is still subject to the elapsed bound).
	if loggedIn && prompts.requiresLogin() && !h.sessions.VerifyReauthBinding(p.Get(reauthParam), info, reauthRequestID(p)) {
		loggedIn = false
	}
	if loggedIn && pre.HasMaxAge && h.maxAgeReauthRequired(info, pre.MaxAge, p) {
		loggedIn = false
	}
	if !loggedIn {
		// prompt=none must never lead to an interactive login: report
		// login_required to the pushed request's (now-trusted) redirect URI
		// with state and iss (OIDC Core §3.1.2.6).
		if prompts.none {
			h.redirectError(w, r, pre.RedirectURI, pre.State, oauth.NewError(oauth.Code("login_required"), "the resource owner is not authenticated"))
			return
		}
		if !h.loginEnabled {
			h.fail(w, r, oauth.AccessDenied("no resource owner login is available"))
			return
		}
		h.redirectToLogin(w, p, pre.HasMaxAge, prompts)
		return
	}
	// Approval is decided before the request is spent, so the approval detour
	// does not burn it either.
	if err := h.svc.CheckUserScope(user, pre.Scope); err != nil {
		h.fail(w, r, err)
		return
	}
	// The consent round trip must preserve the re-authentication binding and
	// max_age so the post-approval authorize still recognises the fresh login
	// (a dropped binding would force a second login for max_age=0).
	consentQuery := url.Values{"client_id": {clientID}, "request_uri": {requestURI}}
	if p.Has(reauthParam) {
		consentQuery.Set(reauthParam, p.Get(reauthParam))
	}
	// A pushed request's prompt is carried inside the stored request and cannot
	// be stripped from the carried query; the consent completion is instead
	// proven by a server-signed single-use binding minted and swapped by the
	// approve action, consumed at issuance.
	forceConsent := prompts.consent && !h.consentDone(p, info)
	if h.requireApproval(w, r, info, user, pre.Client.ID, authcode.ApprovalScope(pre), consentQuery.Encode(), pre.RedirectURI, pre.State, prompts, forceConsent, reauthRequestID(p)) {
		return
	}
	req, err := h.svc.RedeemPushed(r.Context(), clientID, requestURI)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	req.SessionID = info.RecordID
	req.AuthTime = info.AuthTime
	if h.spendReauth(w, r, p, req, req.RedirectURI) {
		return
	}
	if h.spendConsent(w, r, p, req, req.RedirectURI, info) {
		return
	}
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
// only effect is to recognise the login this flow just demanded: the authorize
// endpoint mints a ReauthProof demand, the login handler replaces it with a
// ReauthBinding bound to the exact session the successful login created, and
// the post-login authorize verifies the binding against the current session.
// An absent, forged or stale value simply falls back to the ordinary max_age
// elapsed check.
const reauthParam = "_reauth"

// consentParam carries the consent-completion continuation through the
// post-approval round trip. prompt=consent forces the consent page exactly
// once; a request object or pushed request cannot have its consent value
// stripped from the carried signed/stored form (unlike the query form), so
// the approve action swaps a server-minted ConsentProof demand for a
// ConsentBinding and the authorize endpoint consumes it to drop consent from
// the prompt set exactly once. The value is never client-controlled: it is a
// server-signed token, verified and single-use-consumed at issuance.
const consentParam = "_consent"

// promptSet is the validated, space-delimited set of interactive prompt values
// a request still carries. It is derived only from a parsed, strictly-validated
// prompt parameter (see parsePrompt), so membership is exact.
type promptSet struct {
	none           bool
	login          bool
	selectAccount  bool
	consent        bool
}

func newPromptSet(raw string) promptSet {
	var s promptSet
	for _, v := range strings.Split(raw, " ") {
		switch v {
		case "none":
			s.none = true
		case "login":
			s.login = true
		case "select_account":
			s.selectAccount = true
		case "consent":
			s.consent = true
		}
	}
	return s
}

// requiresLogin reports whether the prompt set demands an interactive
// (re-)authentication: login or select_account (which on this single-account
// server means the same). prompt=none forbids interaction, so it never
// coincides with a login/select_account (parsePrompt rejects the combination).
func (s promptSet) requiresLogin() bool { return s.login || s.selectAccount }

// requiresConsent reports whether the prompt set demands the consent page.
func (s promptSet) requiresConsent() bool { return s.consent }

// dropLogin returns a copy with login and select_account consumed (the login
// interaction being performed now satisfies them), leaving consent and none.
func (s promptSet) dropLogin() promptSet {
	s.login, s.selectAccount = false, false
	return s
}

// dropConsent returns a copy with consent consumed (the consent interaction
// being performed now satisfies it), leaving login/select_account and none.
func (s promptSet) dropConsent() promptSet {
	s.consent = false
	return s
}

// empty reports whether no interactive prompt and no none remain.
func (s promptSet) empty() bool {
	return !s.none && !s.login && !s.selectAccount && !s.consent
}

// encode renders the set back to the canonical space-delimited form, dropping
// the parameter entirely when empty.
func (s promptSet) encode() (string, bool) {
	var out []string
	if s.none {
		out = append(out, "none")
	}
	if s.login {
		out = append(out, "login")
	}
	if s.consent {
		out = append(out, "consent")
	}
	if s.selectAccount {
		out = append(out, "select_account")
	}
	if len(out) == 0 {
		return "", false
	}
	return strings.Join(out, " "), true
}

// reauthRequestID returns a stable fingerprint of the authorization request that
// a re-authentication (or consent-completion) binding must match: a hash of the
// canonical query with the internal _reauth and _consent proof parameters and
// the prompt value removed. Two presentations of the same request produce the
// same ID; a request that differs in any actual parameter (client, redirect_uri,
// scope, max_age, ...) produces a different one, so a binding minted for one
// request cannot satisfy another. prompt is deliberately excluded: it changes
// as each interactive prompt is consumed across the login/consent round trips,
// but the underlying authorization request it governs does not — excluding it
// keeps the fingerprint identical across those transitions so a re-auth binding
// survives the consent detour and vice versa.
func reauthRequestID(p oauth.Params) string {
	v := url.Values{}
	for _, name := range authorizeParamNames {
		if name == reauthParam || name == consentParam || name == "prompt" || !p.Has(name) {
			continue
		}
		v.Set(name, p.Get(name))
	}
	sum := sha256.Sum256([]byte(v.Encode()))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// fromParams returns the value of a single named parameter from an encoded
// query string, or "" when it is absent. It is used to read the internal
// reauthParam and consentParam back out of a carried query without disturbing
// the rest.
func fromParams(encoded, name string) string {
	p, err := oauth.ParseParams(encoded)
	if err != nil {
		return ""
	}
	return p.Get(name)
}

// consentDone returns the verified, single-use consent-completion binding for
// this request when the carried continuation proves this exact session just
// completed prompt=consent for this exact request, and false otherwise. An
// absent, forged, mismatched or already-consumed token is simply "not done":
// the caller re-forces the approval page rather than trusting an unsigned,
// client-controlled marker.
func (h *oauthHandlers) consentDone(p oauth.Params, info session.Info) bool {
	tok := p.Get(consentParam)
	if tok == "" {
		return false
	}
	return h.sessions.VerifyConsentBinding(tok, info.RecordID, reauthRequestID(p))
}

// replaceReauth returns encoded with its _reauth parameter set to value, any
// previous _reauth replaced (never duplicated, so the duplicate-rejecting
// parser always accepts the result). Every other parameter is preserved
// verbatim.
func replaceReauth(encoded, value string) string {
	p, err := oauth.ParseParams(encoded)
	if err != nil {
		// The caller only passes a well-formed canonical query here; on the
		// impossible malformed input, refuse to build a worse one.
		return encoded
	}
	// oauth.Params has no mutation accessor; rebuild through the same
	// canonical form the rest of the flow uses.
	vals := url.Values{}
	for _, name := range authorizeParamNames {
		if name == reauthParam {
			continue
		}
		if p.Has(name) {
			vals.Set(name, p.Get(name))
		}
	}
	vals.Set(reauthParam, value)
	return vals.Encode()
}

// replaceConsent returns encoded with its _consent parameter set to value, any
// previous _consent replaced (never duplicated). The caller mints a
// server-signed demand/binding; an attacker cannot forge a different one
// because the authorize endpoint verifies the signature and consumes it
// single-use.
func replaceConsent(encoded, value string) string {
	p, err := oauth.ParseParams(encoded)
	if err != nil {
		return encoded
	}
	vals := url.Values{}
	for _, name := range authorizeParamNames {
		if name == consentParam {
			continue
		}
		if p.Has(name) {
			vals.Set(name, p.Get(name))
		}
	}
	vals.Set(consentParam, value)
	return vals.Encode()
}

// maxAgeReauthRequired reports whether a session must re-authenticate for a
// max_age request (OIDC Core §3.1.2.1). reauthToken is the carried reauthParam
// value, which may be an unbound demand or a session-bound success. Re-auth is
// required when:
//   - the session's auth time is unknown (zero) — the record predates
//     auth-time tracking;
//   - the session's auth time is in the future — clock skew, still unproven;
//   - max_age=0 (equivalent to prompt=login) — unless the carried binding
//     proves this exact session was created by the login the flow demanded; or
//   - elapsed seconds exceed max_age.
//
// A positive max_age always falls through to the elapsed check: the binding
// never shortcuts a positive age limit, so a consent detour that outlives the
// bound re-authenticates instead of minting a stale code.
func (h *oauthHandlers) maxAgeReauthRequired(info session.Info, maxAge int64, p oauth.Params) bool {
	if info.AuthTime.IsZero() {
		return true
	}
	now := h.clock.Now()
	if info.AuthTime.After(now) {
		return true
	}
	if maxAge == 0 {
		// max_age=0 ≡ prompt=login: without a verified binding to the exact
		// session AND exact request this flow's login created, re-authenticate
		// regardless of age.
		return !h.sessions.VerifyReauthBinding(p.Get(reauthParam), info, reauthRequestID(p))
	}
	return now.Unix()-info.AuthTime.Unix() > maxAge
}

// spendReauth consumes the single-use re-authentication binding for a
// max_age=0 request at the moment its code would be issued, so a replayed
// continuation cannot mint a second code from the same fresh login. It reports
// done=true with a response already written when the binding was already spent
// (a replay) or the store failed; the caller then must not issue a code.
// Requests that did not demand a max_age=0 re-authentication (no binding) are
// left untouched.
func (h *oauthHandlers) spendReauth(w http.ResponseWriter, r *http.Request, p oauth.Params, req authcode.AuthRequest, redirectURI string) (done bool) {
	if !req.HasMaxAge || req.MaxAge != 0 {
		return false
	}
	tok := p.Get(reauthParam)
	if tok == "" {
		// A max_age=0 request can only have passed maxAgeReauthRequired with
		// a verified binding; reaching here without one is a defensive bug
		// guard: demand the re-authentication again rather than minting a
		// token for an unproven login.
		h.redirectToLogin(w, p, true, newPromptSet(req.Prompt))
		return true
	}
	if err := h.svc.ConsumeReauthBinding(r.Context(), h.sessions.ReauthBindingHash(tok)); err == nil {
		return false
	} else if errors.Is(err, oauth.ErrAlreadyConsumed) {
		// This binding already oversaw a code: the continuation was replayed.
		// max_age=0 ≡ prompt=login, so demand a fresh login instead of a code.
		h.redirectToLogin(w, p, true, newPromptSet(req.Prompt))
		return true
	} else {
		// Store failure: fail closed, never issue a code under an unspent
		// (and therefore replayable) binding.
		h.redirectError(w, r, redirectURI, req.State, oauth.ServerError(err))
		return true
	}
}

// spendConsent consumes the single-use consent-completion binding at the moment
// a code would be issued under it. It is only reached when requireApproval saw
// a consentDone binding (a server-signed proof this session just consented to
// this request); consuming it here makes the completion single-use, so a
// replayed continuation cannot mint a second code. A request that carried no
// consent binding is left untouched. On replay the consent must be obtained
// again (the approval is already stored, so this re-forces the approval page);
// on store failure it fails closed.
func (h *oauthHandlers) spendConsent(w http.ResponseWriter, r *http.Request, p oauth.Params, req authcode.AuthRequest, redirectURI string, info session.Info) (done bool) {
	tok := p.Get(consentParam)
	if tok == "" || !h.sessions.VerifyConsentBinding(tok, info.RecordID, reauthRequestID(p)) {
		return false
	}
	if err := h.svc.ConsumeConsentBinding(r.Context(), h.sessions.ConsentBindingHash(tok)); err == nil {
		return false
	} else if errors.Is(err, oauth.ErrAlreadyConsumed) {
		// The binding already oversaw a code: the continuation was replayed.
		// The approval is now stored, so there is nothing left to show the
		// user apart from a fresh consent; refuse with an error rather than
		// minting a second code.
		h.redirectError(w, r, redirectURI, req.State, oauth.NewError(oauth.Code("consent_required"), "the consent decision was already used"))
		return true
	} else {
		h.redirectError(w, r, redirectURI, req.State, oauth.ServerError(err))
		return true
	}
}

// redirectToLogin sends the browser to the login form carrying the request.
// When the request demanded max_age a fresh re-authentication demand is minted
// now and replaces any previous _reauth in the carried query (a renewal never
// appends a second copy, which the duplicate-rejecting parser would refuse).
// The carried query is also sealed into a short-lived cookie: non-browser
// clients (the conformance runner) post credentials to the login form without
// echoing the return_query field, so the login handler recovers it from this
// cookie to direct the post-login authorization continuation.
func (h *oauthHandlers) redirectToLogin(w http.ResponseWriter, p oauth.Params, hasMaxAge bool, prompts promptSet) {
	// The login interaction being performed now consumes prompt=login and
	// prompt=select_account from the carried query: they must not re-force a
	// re-authentication on the continuation. prompt=consent and prompt=none
	// survive (the consent may still be outstanding; none is never interactive).
	pr := prompts.dropLogin()
	rq, err := h.carryPromptQuery(p, pr)
	if err != nil {
		// The validated prompt cannot fail to re-encode; on the impossible
		// case, refuse rather than dropping it.
		return
	}
	// A re-authentication demand is minted for max_age and for prompt=login /
	// prompt=select_account. max_age=0 (≡ prompt=login) binds a fresh login so
	// a second-granularity loop is avoided; a pushed request or request object
	// cannot have its prompt stripped from the carried signed/stored form, so
	// the signed binding is what proves the demanded login happened and breaks
	// the loop there too. The query form strips the prompt (above) and so does
	// not need the binding, but minting it keeps the fingerprint and login
	// handler uniform and is harmless (it is ignored when no re-auth is due).
	if hasMaxAge || prompts.requiresLogin() {
		rq = replaceReauth(rq, h.sessions.ReauthProof(reauthRequestID(p)))
	}
	h.setPendingReturnCookie(w, rq)
	w.Header().Set("Location", "/auth/login?return_query="+url.QueryEscape(rq))
	w.WriteHeader(http.StatusFound)
}

// carryPromptQuery returns canonicalQuery(p) with the prompt value replaced by
// the still-outstanding prompt set pr (dropping the parameter entirely when
// empty). It is how each interactive hop consumes exactly the prompt it
// satisfies without touching any other request parameter, so the fingerprint
// (which excludes prompt) remains stable across the round trips.
func (h *oauthHandlers) carryPromptQuery(p oauth.Params, pr promptSet) (string, error) {
	v := url.Values{}
	for _, name := range authorizeParamNames {
		if !p.Has(name) {
			continue
		}
		if name == "prompt" {
			if enc, ok := pr.encode(); ok {
				v.Set(name, enc)
			}
			continue
		}
		v.Set(name, p.Get(name))
	}
	return v.Encode(), nil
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
// prompt is carried verbatim here: each interactive hop consumes exactly the
// prompt it satisfies (see redirectToLogin and requireApproval), so there is no
// blanket up-front strip that would lose a prompt the next hop still needs.
func canonicalQuery(p oauth.Params) string {
	v := url.Values{}
	for _, name := range authorizeParamNames {
		if !p.Has(name) {
			continue
		}
		v.Set(name, p.Get(name))
	}
	return v.Encode()
}

// authorizeParamNames is the set of authorization request parameters this
// server understands; anything else is not carried across the login. max_age
// is deliberately carried (not stripped): the freshness requirement must
// survive the round trip so a replayed query cannot mint a token for a stale
// session, and a signed re-authentication binding (reauthParam) marks the
// exact session whose fresh login satisfies it.
var authorizeParamNames = []string{
	"response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
	"code_challenge", "code_challenge_method", "request", "request_uri", "resource",
	"authorization_details", "prompt", "max_age", reauthParam, consentParam,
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
