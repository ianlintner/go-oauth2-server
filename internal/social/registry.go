// Package social implements the social-login provider registry and the
// CSRF-state binding used by GET /auth/login/{provider} and
// GET /auth/callback/{provider} (contract operations profile §4).
//
// Provider credentials are read from the environment and held as
// config.Secret values so they can never be logged or echoed. Provider
// authorize/token/userinfo endpoints are the real providers' fixed
// public URLs by default. In conformance mode only, validated loopback
// overrides point them at the runner-owned mock IdP (contract §7.10).
package social

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/config"
)

// Endpoints are the three fixed provider URLs. The zero value means the
// provider's built-in public endpoints; tests can install an httptest server
// through Registry.SetEndpoints without making endpoints operator-configurable.
type Endpoints struct {
	Authorize string
	Token     string
	Userinfo  string
}

// Provider is one supported identity provider.
type Provider struct {
	Name       string
	Endpoints  Endpoints
	Scopes     []string
	PKCE       bool
	ClientID   config.Secret
	ClientKey  config.Secret
	Configured bool
}

// Registry is the set of known providers and their credential state. A
// provider is enabled only when both its client id and secret are set.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]*Provider
}

var builtins = map[string]Endpoints{
	"google": {
		// #nosec G101 -- fixed public endpoint, not a credential.
		Authorize: "https://accounts.google.com/o/oauth2/v2/auth",
		// #nosec G101 -- fixed public endpoint, not a credential.
		Token: "https://oauth2.googleapis.com/token",
		// #nosec G101 -- fixed public endpoint, not a credential.
		Userinfo: "https://openidconnect.googleapis.com/v1/userinfo",
	},
	"github": {
		// #nosec G101 -- fixed public endpoint, not a credential.
		Authorize: "https://github.com/login/oauth/authorize",
		// #nosec G101 -- fixed public endpoint, not a credential.
		Token: "https://github.com/login/oauth/access_token",
		// #nosec G101 -- fixed public endpoint, not a credential.
		Userinfo: "https://api.github.com/user",
	},
	"microsoft": {
		// #nosec G101 -- fixed public endpoint, not a credential.
		Authorize: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		// #nosec G101 -- fixed public endpoint, not a credential.
		Token: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
		// #nosec G101 -- fixed public endpoint, not a credential.
		Userinfo: "https://graph.microsoft.com/oidc/userinfo",
	},
	"azure": {
		// #nosec G101 -- fixed public endpoint, not a credential.
		Authorize: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
		// #nosec G101 -- fixed public endpoint, not a credential.
		Token: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
		// #nosec G101 -- fixed public endpoint, not a credential.
		Userinfo: "https://graph.microsoft.com/oidc/userinfo",
	},
	"okta": {
		// #nosec G101 -- placeholder public endpoint, not a credential.
		Authorize: "https://REPLACE-ME.okta.com/oauth2/default/v1/authorize",
		// #nosec G101 -- placeholder public endpoint, not a credential.
		Token: "https://REPLACE-ME.okta.com/oauth2/default/v1/token",
		// #nosec G101 -- placeholder public endpoint, not a credential.
		Userinfo: "https://REPLACE-ME.okta.com/oauth2/default/v1/userinfo",
	},
	"auth0": {
		// #nosec G101 -- placeholder public endpoint, not a credential.
		Authorize: "https://REPLACE-ME.auth0.com/authorize",
		// #nosec G101 -- placeholder public endpoint, not a credential.
		Token: "https://REPLACE-ME.auth0.com/oauth2/token",
		// #nosec G101 -- placeholder public endpoint, not a credential.
		Userinfo: "https://REPLACE-ME.auth0.com/userinfo",
	},
}

// NewRegistry builds the registry from an environment lookup. Endpoint
// overrides are accepted only from the validated conformance-mode config;
// without them every provider keeps its fixed public endpoints.
func NewRegistry(getenv func(string) string) *Registry {
	return NewRegistryWithEndpoints(getenv, nil)
}

// NewRegistryWithEndpoints installs validated conformance-mode endpoint
// overrides. Production callers pass nil: fixed provider endpoints are never
// operator-configurable outside conformance mode.
func NewRegistryWithEndpoints(getenv func(string) string, overrides map[string]Endpoints) *Registry {
	r := &Registry{providers: make(map[string]*Provider, len(builtins))}
	for name, ep := range builtins {
		if override, ok := overrides[name]; ok {
			ep = override
		}
		prefix := "OAUTH2_" + strings.ToUpper(name) + "_"
		id := config.Secret(strings.TrimSpace(getenv(prefix + "CLIENT_ID")))
		secret := config.Secret(strings.TrimSpace(getenv(prefix + "CLIENT_SECRET")))
		p := &Provider{
			Name:       name,
			Endpoints:  ep,
			Scopes:     []string{"openid", "profile", "email"},
			PKCE:       name != "github",
			ClientID:   id,
			ClientKey:  secret,
			Configured: id != "" && secret != "",
		}
		if name == "github" {
			p.Scopes = []string{"user:email"}
		}
		// Per-tenant providers have placeholder hosts at this cut. Setting
		// credentials alone must never send a secret or code to a placeholder
		// tenant; they stay unconfigured until a domain is configurable.
		if name == "okta" || name == "auth0" {
			p.Configured = false
		}
		r.providers[name] = p
	}
	return r
}

// Has reports whether name is a known (supported) provider.
func (r *Registry) Has(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.providers[name]
	return ok
}

// Configured reports whether name is known and has both credentials.
func (r *Registry) Configured(name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[name]
	return ok && p.Configured
}

// AnyConfigured reports whether at least one provider can be used.
func (r *Registry) AnyConfigured() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.providers {
		if p.Configured {
			return true
		}
	}
	return false
}

// Provider returns a copy of the named provider.
func (r *Registry) Provider(name string) (Provider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[name]
	if !ok {
		return Provider{}, false
	}
	return *p, true
}

// SetEndpoints installs test endpoints for a provider (used by httptest-based
// success-path tests). It never accepts operator input.
func (r *Registry) SetEndpoints(name string, ep Endpoints) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p, ok := r.providers[name]; ok {
		p.Endpoints = ep
	}
}

// Clear removes all credentials (test seam).
func (r *Registry) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.providers {
		p.Configured = false
	}
}

// AuthorizeURL builds the provider redirect with client_id, redirect_uri,
// response_type, scope, state and (when supported) a PKCE S256 challenge.
func AuthorizeURL(p Provider, redirectURI, state string, verifier string) (string, error) {
	if p.Endpoints.Authorize == "" {
		return "", errors.New("social: provider has no authorize endpoint")
	}
	u, err := url.Parse(p.Endpoints.Authorize)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("client_id", string(p.ClientID))
	q.Set("redirect_uri", redirectURI)
	q.Set("response_type", "code")
	q.Set("scope", strings.Join(p.Scopes, " "))
	q.Set("state", state)
	if p.PKCE {
		sum := sha256.Sum256([]byte(verifier))
		q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
		q.Set("code_challenge_method", "S256")
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// NewHTTPClient returns the bounded, redirect-free client used for token and
// userinfo calls. Provider bodies never reach a browser response verbatim.
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ProviderError marks an upstream failure whose details are never exposed.
type ProviderError struct{ Cause error }

func (e *ProviderError) Error() string { return "social: provider exchange failed" }
func (e *ProviderError) Unwrap() error { return e.Cause }

// Exchange exchanges a code for userinfo at the provider endpoints. It is a
// separate step from the HTTP handlers so the success path can be covered by a
// fake provider in unit tests.
func Exchange(client *http.Client, p Provider, code, verifier, redirectURI string) (UserInfo, error) {
	if client == nil {
		client = NewHTTPClient(0)
	}
	if p.Endpoints.Token == "" || p.Endpoints.Userinfo == "" {
		return UserInfo{}, &ProviderError{Cause: errors.New("provider has no token/userinfo endpoint")}
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {string(p.ClientID)},
		"client_secret": {string(p.ClientKey)},
	}
	if p.PKCE {
		form.Set("code_verifier", verifier)
	}
	req, err := http.NewRequest(http.MethodPost, p.Endpoints.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return UserInfo{}, &ProviderError{Cause: err}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	tokenRes, err := client.Do(req)
	if err != nil {
		return UserInfo{}, &ProviderError{Cause: err}
	}
	// Close each response body against its own variable: reusing `res` here
	// would nil-deref on a failed userinfo call and leak the token body.
	defer func() { _ = tokenRes.Body.Close() }()
	if tokenRes.StatusCode != http.StatusOK {
		return UserInfo{}, &ProviderError{Cause: fmt.Errorf("token endpoint status %d", tokenRes.StatusCode)}
	}
	var token struct {
		AccessToken string `json:"access_token"`
	}
	if err := decodeBounded(tokenRes, &token); err != nil || token.AccessToken == "" {
		return UserInfo{}, &ProviderError{Cause: errors.New("missing access token")}
	}

	req, err = http.NewRequest(http.MethodGet, p.Endpoints.Userinfo, nil)
	if err != nil {
		return UserInfo{}, &ProviderError{Cause: err}
	}
	req.Header.Set("Authorization", "Bearer "+token.AccessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "go-oauth2-server-social-login")
	userRes, err := client.Do(req)
	if err != nil {
		return UserInfo{}, &ProviderError{Cause: err}
	}
	defer func() { _ = userRes.Body.Close() }()
	if userRes.StatusCode != http.StatusOK {
		return UserInfo{}, &ProviderError{Cause: fmt.Errorf("userinfo endpoint status %d", userRes.StatusCode)}
	}
	var info struct {
		Sub   string `json:"sub"`
		ID    any    `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := decodeBounded(userRes, &info); err != nil {
		return UserInfo{}, &ProviderError{Cause: err}
	}
	if info.Sub == "" {
		// GitHub's /user endpoint returns a numeric/string "id", not "sub".
		switch v := info.ID.(type) {
		case string:
			info.Sub = v
		case float64:
			info.Sub = strconv.FormatInt(int64(v), 10)
		}
	}
	if info.Sub == "" {
		return UserInfo{}, &ProviderError{Cause: errors.New("missing sub claim")}
	}
	return UserInfo{Provider: p.Name, Sub: info.Sub, Email: info.Email, Name: info.Name}, nil
}

// UserInfo is the subset of provider claims needed to map a social identity
// to a local user.
type UserInfo struct {
	Provider string `json:"-"`
	Sub      string `json:"sub"`
	Email    string `json:"email"`
	Name     string `json:"name"`
}

// LocalUsername follows the reference's mapping: "<provider>:<sub>".
func (u UserInfo) LocalUsername() string { return u.Provider + ":" + u.Sub }

// randomToken returns n cryptographically secure bytes as base64url text.
func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
