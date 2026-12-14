package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/social"
)

// socialStateTTL bounds how long an initiation round trip may take.
const socialStateTTL = 5 * time.Minute

// socialStateCookieName is the state cookie presented by the browser on
// callback. The __Host- prefix prevents a sibling subdomain from planting a
// validly signed state (login CSRF), matching the session cookie's policy;
// browsers reject that prefix over plain HTTP, so development uses the
// unprefixed name. It is deliberately the FIRST Set-Cookie on the login
// response so the contract's cookie.first capture replays it.
const (
	socialStateCookieSecure = "__Host-oauth2_social_state"
	socialStateCookieDev    = "oauth2_social_state"
)

// socialHandlers holds the dependencies of the two social-login routes.
type socialHandlers struct {
	registry *social.Registry
	codec    *social.Codec
	sessions *session.Manager
	users    oauth.UserRepository
	client   *http.Client
	issuer   string
	// defaultReturnTo is used only when the login request has no return_to.
	defaultReturnTo string
}

func newSocialHandlers(d Deps) *socialHandlers {
	h := &socialHandlers{
		registry: d.Social,
		codec:    social.NewCodec(d.SocialStateKey, socialStateTTL),
		sessions: d.Sessions,
		users:    d.Users,
		client:   d.SocialHTTPClient,
		issuer:   d.Issuer,
		// SafeReturnTo is applied again on issue, so an unsafe configured
		// default can never become a redirect target.
		defaultReturnTo: social.SafeReturnTo(d.SocialDefaultReturnTo),
	}
	if d.SocialReplay != nil {
		h.codec.Replay = d.SocialReplay
	}
	return h
}

func (s *socialHandlers) socialCookieName() string {
	if s.sessions.Secure() {
		return socialStateCookieSecure
	}
	return socialStateCookieDev
}

// socialCookie builds the state cookie. Every callback consumes the state,
// including ones rejected by a later guard.
// #nosec G124 -- Secure follows the deployment (sessions.Secure()).
func (s *socialHandlers) socialCookie(value string, maxAge int, expires time.Time) *http.Cookie {
	var c http.Cookie
	c.Name = s.socialCookieName()
	c.Value = value
	c.Path = "/"
	c.MaxAge = maxAge
	c.Expires = expires
	c.HttpOnly = true
	c.Secure = s.sessions.Secure()
	c.SameSite = http.SameSiteLaxMode
	return &c
}

// clearSocialCookie instructs the browser to drop its pending login state.
func (s *socialHandlers) clearSocialCookie(w http.ResponseWriter) {
	http.SetCookie(w, s.socialCookie("", -1, time.Time{}))
}

// login starts the authorization-code flow against a configured provider.
func (s *socialHandlers) login(w http.ResponseWriter, r *http.Request, provider string) {
	noStore(w)
	p, known := s.registry.Provider(provider)
	if !known {
		writeSocialError(w, oauth.InvalidRequest("unsupported social login provider"))
		return
	}
	if !p.Configured || p.Endpoints.Authorize == "" {
		writeSocialError(w, socialProviderNotConfigured(provider))
		return
	}

	returnTo := r.URL.Query().Get("return_to")
	if returnTo == "" {
		returnTo = s.defaultReturnTo
	}
	st, err := s.codec.Issue(provider, returnTo)
	if err != nil {
		writeSocialError(w, oauth.ServerError(err))
		return
	}
	sealed, err := st.Seal()
	if err != nil {
		writeSocialError(w, oauth.ServerError(err))
		return
	}
	http.SetCookie(w, s.socialCookie(sealed, 0, time.Now().UTC().Add(socialStateTTL)))

	callback := strings.TrimRight(s.issuer, "/") + "/auth/callback/" + url.PathEscape(provider)
	target, err := social.AuthorizeURL(p, callback, st.State, st.Verifier)
	if err != nil {
		writeSocialError(w, oauth.ServerError(err))
		return
	}
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusFound)
}

// callback applies the contract's guard order: state required, state match,
// provider binding, then support. Every callback clears the state cookie and
// marks its state consumed, even when a guard rejects it.
func (s *socialHandlers) callback(w http.ResponseWriter, r *http.Request, provider string) {
	noStore(w)
	raw, err := r.Cookie(s.socialCookieName())
	if err != nil || raw.Value == "" {
		writeSocialError(w, oauth.AccessDenied("social login state is required"))
		return
	}
	s.clearSocialCookie(w)
	if err := s.codec.ConsumeContext(r.Context(), raw.Value); err != nil {
		writeSocialError(w, oauth.AccessDenied("social login state is invalid"))
		return
	}
	st, err := s.codec.Open(raw.Value)
	if err != nil || !subtleMatch(r.URL.Query().Get("state"), st.State) {
		writeSocialError(w, oauth.AccessDenied("social login state does not match"))
		return
	}
	if !s.registry.Has(provider) {
		writeSocialError(w, oauth.InvalidRequest("unsupported social login provider"))
		return
	}
	if st.Provider != provider {
		writeSocialError(w, oauth.InvalidRequest("social login provider mismatch"))
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		writeSocialError(w, oauth.InvalidRequest("authorization code is required"))
		return
	}
	p, _ := s.registry.Provider(provider)
	if !p.Configured || p.Endpoints.Token == "" || p.Endpoints.Userinfo == "" {
		writeSocialError(w, socialProviderNotConfigured(provider))
		return
	}
	callback := strings.TrimRight(s.issuer, "/") + "/auth/callback/" + url.PathEscape(provider)
	info, err := social.Exchange(s.client, p, code, st.Verifier, callback)
	if err != nil {
		// Upstream status, URL, token and body are internal only: the browser
		// sees one opaque error code with no provider detail.
		writeSocialError(w, oauth.ServerError(fmt.Errorf("social exchange: %w", err)))
		return
	}
	user, err := s.findOrCreateUser(r.Context(), info)
	if err != nil {
		writeSocialError(w, oauth.ServerError(err))
		return
	}
	// The social user has no password. Issue binds the session to the user's
	// stored credential (the empty hash for a freshly provisioned account), so
	// currentUser accepts it; the cookie is still signed and unguessable, and a
	// later password change supersedes the social session like any other.
	if _, err := s.sessions.Issue(r.Context(), w, user.Username, user.PasswordHash); err != nil {
		writeSocialError(w, oauth.ServerError(err))
		return
	}
	w.Header().Set("Location", social.SafeReturnTo(st.ReturnTo))
	w.WriteHeader(http.StatusFound)
}

// findOrCreateUser mirrors the reference mapping: the local username is
// "<provider>:<sub>"; an existing user with that name is reused, otherwise a
// new one is provisioned with the provider-supplied email.
func (s *socialHandlers) findOrCreateUser(ctx context.Context, info social.UserInfo) (oauth.User, error) {
	username := info.LocalUsername()
	if u, err := s.users.GetByUsername(ctx, username); err == nil {
		return u, nil
	} else if !errors.Is(err, oauth.ErrNotFound) {
		return oauth.User{}, err
	}
	id, err := randomCredential()
	if err != nil {
		return oauth.User{}, err
	}
	u := oauth.User{ID: "social-" + id, Username: username, Email: info.Email, Scopes: []string{"openid", "profile", "email"}}
	if err := s.users.Create(ctx, u); err != nil {
		// Two concurrent first logins can race to provision the same
		// identity; the loser re-reads the winner's row instead of failing.
		if errors.Is(err, oauth.ErrConflict) {
			if existing, getErr := s.users.GetByUsername(ctx, username); getErr == nil {
				return existing, nil
			}
		}
		return oauth.User{}, err
	}
	return u, nil
}

// subtleMatch compares two state strings without early exit on mismatch.
func subtleMatch(got, want string) bool {
	if len(got) != len(want) {
		return false
	}
	var diff byte
	for i := range got {
		diff |= got[i] ^ want[i]
	}
	return diff == 0
}

// provider_not_configured is an operations-profile extension of the RFC 6749
// error codes, answered with status 400 and a JSON `error` member.
func socialProviderNotConfigured(provider string) *oauth.Error {
	return &oauth.Error{Code: oauth.Code("provider_not_configured"), Description: provider + " login is not configured"}
}

func writeSocialError(w http.ResponseWriter, err error) {
	WriteError(w, err)
}

// randomCredential returns a fresh unguessable value. Social users have no
// password, so their session credential tag is a random per-login value.
func randomCredential() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
