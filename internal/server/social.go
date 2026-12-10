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

// socialCookieName is the state cookie presented by the browser on callback.
// It is deliberately the FIRST Set-Cookie on the login response so the
// contract's cookie.first capture replays it.
const socialCookieName = "oauth2_social_state"

// socialHandlers holds the dependencies of the two social-login routes.
type socialHandlers struct {
	registry *social.Registry
	codec    *social.Codec
	sessions *session.Manager
	users    oauth.UserRepository
	client   *http.Client
	issuer   string
}

func newSocialHandlers(d Deps) *socialHandlers {
	return &socialHandlers{
		registry: d.Social,
		codec:    social.NewCodec(d.SocialStateKey, socialStateTTL),
		sessions: d.Sessions,
		users:    d.Users,
		client:   d.SocialHTTPClient,
		issuer:   d.Issuer,
	}
}

// socialCookie builds the state cookie. Every callback consumes the state,
// including ones rejected by a later guard.
// #nosec G124 -- Secure follows the deployment (sessions.Secure()).
func (s *socialHandlers) socialCookie(value string, maxAge int, expires time.Time) *http.Cookie {
	var c http.Cookie
	c.Name = socialCookieName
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

	st, err := s.codec.Issue(provider, r.URL.Query().Get("return_to"))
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
	raw, err := r.Cookie(socialCookieName)
	if err != nil || raw.Value == "" {
		writeSocialError(w, oauth.AccessDenied("social login state is required"))
		return
	}
	s.clearSocialCookie(w)
	if err := s.codec.Consume(raw.Value); err != nil {
		writeSocialError(w, oauth.AccessDenied("social login state is invalid"))
		return
	}
	st, err := s.codec.Open(raw.Value)
	if err != nil || !subtleMatch(r.URL.Query().Get("state"), st.State) {
		writeSocialError(w, oauth.AccessDenied("social login state does not match"))
		return
	}
	if st.Provider != provider {
		writeSocialError(w, oauth.InvalidRequest("social login provider mismatch"))
		return
	}
	if !s.registry.Has(provider) {
		writeSocialError(w, oauth.InvalidRequest("unsupported social login provider"))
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
	// The social user has no password: issue the login session with a
	// per-login random credential tag so no seeded password can be guessed.
	placeholder, err := randomCredential()
	if err != nil {
		writeSocialError(w, oauth.ServerError(err))
		return
	}
	if err := s.sessions.Issue(r.Context(), w, user.Username, placeholder); err != nil {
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
