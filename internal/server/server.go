// Package server assembles the HTTP surface of the OAuth2 server.
//
// Health and readiness are always routed. The authorization-code endpoints
// (authorize, token, metadata) are routed only when a Service is supplied, and
// the resource-owner login form only in conformance mode: this slice has no
// user-management surface, so credential entry exists solely as the shared
// contract's test-mode login (contract/sut-interface.md §3, §5).
package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/dpop"
	"github.com/ianlintner/go-oauth2-server/internal/health"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/observability"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/social"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// KeyRotator changes the active signing key and retains the previous public
// key for the requested grace period (conformance interface §7.14).
type KeyRotator interface {
	Rotate(alg string, grace time.Duration) (newKID, prevKID string, err error)
}

// Deps are the collaborators the router needs.
type Deps struct {
	// Metrics is opt-in; /metrics is absent when nil.
	Metrics *observability.Metrics
	// Ping reports whether the backing store is reachable; nil means always up.
	Ping func(context.Context) error
	// Conformance enables the test-mode login form. ConformanceDetail carries
	// non-secret seed stats onto /ready only in that mode; nil means normal
	// mode and no test detail is exposed anywhere.
	Conformance       bool
	ConformanceDetail *health.ConformanceDetail
	KeyRotator        KeyRotator // Optional; ignored outside conformance mode.

	// Service and Sessions enable the OAuth endpoints; both are required
	// together. Issuer is the exact configured issuer identifier (RFC 9207
	// iss, RFC 8414 issuer); it is never normalized.
	Service  *authcode.Service
	Sessions *session.Manager
	Issuer   string

	// Clock supplies the current time to the OAuth handlers for fresh-session
	// checks (OIDC max_age). Nil defaults to the system clock.
	Clock oauth.Clock

	// Social is enabled when a provider registry and a user store are wired.
	// SocialStateKey derives the HMAC that signs the login state cookie; when
	// at least one provider is configured the state is single use. SocialReplay
	// is the shared replay store (JWTReplays) that makes that guarantee hold
	// across replicas and restarts; nil falls back to an in-process map.
	Social           *social.Registry
	SocialStateKey   []byte
	Users            oauth.UserRepository
	SocialReplay     oauth.JWTReplayRepository
	SocialHTTPClient *http.Client
	// SocialDefaultReturnTo is the conformance-mode destination after a
	// successful social login when the login request carries no return_to.
	// Empty keeps the safe default "/". Always re-validated as same-origin.
	SocialDefaultReturnTo string

	// Clients is the client registry used by RP-initiated logout to resolve
	// id_token_hint audiences and post_logout_redirect_uris. When nil (no
	// Service/Sessions) the logout endpoint is not mounted.
	Clients oauth.ClientRepository

	// LogoutNotifier is the front/back-channel notification seam. Nil uses a
	// no-op so no notification is sent before ticket 3.
	LogoutNotifier LogoutNotifier

	// LogoutHTTPClient optionally overrides the back-channel HTTP client. The
	// default refuses redirects and dials only public addresses.
	LogoutHTTPClient *http.Client

	// Tokens enables the token-lifecycle endpoints (introspection,
	// revocation, JWKS) and discovery extension. When Service/Sessions are
	// supplied it must also be non-nil, or those endpoints answer 500.
	Tokens *token.Service

	// DPoP enables RFC 9449 sender-constrained access tokens at the token
	// endpoint and /oauth/userinfo. Nil leaves DPoP off: a DPoP header on a
	// token request is ignored and bearer tokens are issued.
	DPoP *dpop.Verifier

	// DPoPNonces, when non-nil (and DPoP is set), requires a current
	// server-provided nonce in DPoP proofs at the token endpoint (RFC 9449
	// §8) and answers with a fresh DPoP-Nonce header. DPoPNonceResources
	// extends the requirement to /oauth/userinfo (§9). Both are opt-in.
	DPoPNonces         *dpop.NonceSource
	DPoPNonceResources bool

	// MTLSBaseURL is the https origin of the native RFC 8705 mTLS listener,
	// set only when that listener is enabled. It switches on tls_client_auth
	// and certificate-bound-token metadata and, in conformance mode, the
	// /conformance/capabilities advertisement. Empty leaves mTLS off.
	MTLSBaseURL string

	// ProviderBaseURLConfigurable is set only when validated conformance-mode
	// endpoint overrides are active; it advertises the §7.10 capability.
	ProviderBaseURLConfigurable bool

	// Logger receives internal error causes, which are never sent to clients.
	Logger *slog.Logger

	// ProtectedResources are the strictly validated seeded RFC 9728 entries
	// (contract §2b). They back path-insertion metadata and are reserved for
	// Slice 3's allowed_clients check. ACRValuesSupported is parsed wiring for
	// Slice 4a; it is NOT published in discovery here.
	ProtectedResources []conformance.ProtectedResource
	ACRValuesSupported []string

	// RegistrationEnabled mounts RFC 7591 dynamic client registration at
	// POST /connect/register. It is open registration (no initial access
	// token) and is therefore refused in production by internal/config.
	// RegistrationScopes is the ceiling of scopes a registrant may request.
	RegistrationEnabled bool
	RegistrationScopes  []string
}

// NewRouter returns a router with no dependencies, serving liveness only
// semantics for both probes.
func NewRouter() http.Handler { return New(Deps{}) }

// New returns the server's HTTP handler.
//
// It uses the standard library method/path ServeMux (Go 1.22+) rather than a
// framework, keeping protocol behavior explicit and observable. GET /health
// (and its /healthz alias) is liveness; GET /ready is readiness and fails when
// the store is unreachable.
func New(d Deps) http.Handler {
	ping := d.Ping
	if ping == nil {
		ping = func(context.Context) error { return nil }
	}
	// A conformance-only fault switch wraps the readiness ping before any
	// handler sees it. Normal mode never wraps or changes the store.
	var fault *storageFault
	if d.Conformance {
		fault = &storageFault{}
		ping = fault.wrapPing(ping)
	}
	detail := d.ConformanceDetail
	mux := http.NewServeMux()
	// A successful social login with no return_to lands here (see
	// social.SafeReturnTo). Without a handler the default destination would
	// be a 404; keep this minimal and free of session details.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// The conformance-mode default post-login destination must be a real
	// route, not a 404. Config validation keeps it a safe same-origin path.
	if d.SocialDefaultReturnTo != "" {
		mux.HandleFunc("GET "+d.SocialDefaultReturnTo, func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		})
	}
	// RFC 9728 Protected Resource Metadata: the root document always exists,
	// path insertion only for strictly validated seeded resources (§3.1).
	prh := newProtectedResourceHandlers(d)
	mux.HandleFunc("GET "+protectedResourcePath, prh.metadata)
	mux.HandleFunc("GET "+protectedResourcePath+"/{path...}", prh.pathMetadata)
	mux.Handle("GET /healthz", health.NewHandler())
	mux.Handle("GET /health", health.NewHandler())
	mux.Handle("GET /ready", health.NewReadyHandler(ping, detail))
	// Event ingest has no Go implementation; report the truthful disabled
	// shape (Rust reference: {"enabled":false,"plugins":[]}). Unauthenticated:
	// this is an operational probe, not a data surface.
	mux.HandleFunc("GET /events/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "plugins": []string{}})
	})
	if d.Metrics != nil {
		mux.Handle("GET /metrics", d.Metrics.Handler())
	}

	if d.Social != nil && d.Sessions != nil && d.Users != nil {
		s := newSocialHandlers(d)
		mux.HandleFunc("GET /auth/login/{provider}", func(w http.ResponseWriter, r *http.Request) {
			s.login(w, r, r.PathValue("provider"))
		})
		mux.HandleFunc("GET /auth/callback/{provider}", func(w http.ResponseWriter, r *http.Request) {
			s.callback(w, r, r.PathValue("provider"))
		})
	}

	if d.Conformance {
		mux.HandleFunc("GET /conformance/capabilities", capabilities(d.MTLSBaseURL, d.ProviderBaseURLConfigurable, d.KeyRotator != nil))
		mux.HandleFunc("POST /conformance/storage-fault", storageFaultHandler(fault))
		if d.KeyRotator != nil {
			mux.HandleFunc("POST /conformance/rotate-signing-key", rotateSigningKeyHandler(d.KeyRotator))
		}
	}

	if d.Service != nil && d.Sessions != nil {
		h := newOAuthHandlers(d)
		mux.HandleFunc("GET /.well-known/oauth-authorization-server", h.metadata)
		mux.HandleFunc("GET /.well-known/openid-configuration", h.openidConfiguration)
		mux.HandleFunc("GET /.well-known/jwks.json", h.jwks)
		mux.HandleFunc("/oauth/authorize", h.authorize)
		mux.HandleFunc("/oauth/token", h.token)
		mux.HandleFunc("POST /oauth/introspect", h.introspect)
		mux.HandleFunc("POST /oauth/revoke", h.revoke)
		mux.HandleFunc("/oauth/userinfo", h.userinfo)
		mux.HandleFunc("/oauth/par", h.par)
		if d.RegistrationEnabled {
			mux.HandleFunc("/connect/register", h.register)
			mux.HandleFunc("/connect/register/", h.clientConfiguration)
		}
		if d.Conformance {
			mux.HandleFunc("GET /conformance/protected", h.stepUpProtected)
			// The device grant needs the verification page, which needs a
			// resource-owner login; both exist only here, so the grant is
			// fail-closed (404, not advertised) elsewhere.
			mux.HandleFunc("/oauth/device_authorization", h.deviceAuthorization)
			mux.HandleFunc("/oauth/device/verify", h.deviceVerify)
			mux.HandleFunc("GET /auth/login", h.loginForm)
			mux.HandleFunc("POST /auth/login", h.loginSubmit)
			mux.HandleFunc("GET /auth/consent", h.consentForm)
			mux.HandleFunc("POST /auth/consent", h.consentSubmit)
			mux.HandleFunc("POST /auth/logout", h.logout)
			// RP-Initiated Logout is mounted with the resource-owner login:
			// it ends that login session, so it does not exist where no
			// login surface exists.
			if h.logoutEnabled {
				mux.HandleFunc("/oauth/logout", h.oidcLogout)
			}
		}
	}
	handler := hardenHeaders(mux)
	if d.Metrics != nil {
		handler = d.Metrics.Wrap(handler)
	}
	return handler
}

// hardenHeaders sets response headers that are safe on every route: no MIME
// sniffing, no framing (clickjacking of the login form), no referrer leakage
// of authorization URLs, and a CSP that forbids loading anything. The CSP
// deliberately omits form-action: browsers apply it to the redirect chain
// that follows a form post, which would block the login -> authorize ->
// client redirect.
func hardenHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
