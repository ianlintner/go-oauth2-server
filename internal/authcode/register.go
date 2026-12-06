package authcode

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
)

// Dynamic client registration (RFC 7591) and client configuration management
// (RFC 7592). Policy (proposed for owner review, docs/extended-grants.md):
// registration is off unless the operator enables it; registered clients are
// limited to a fixed safe subset of grants and authentication methods;
// redirect URIs follow the same rules as the authorization endpoint.

// RegistrationRequest is the subset of RFC 7591 §2 metadata this server
// honors. Unrecognized members are ignored (RFC 7591 §2); software_statement
// is understood but unsupported and rejected by the HTTP layer. jwks and
// jwks_uri are honored for private_key_jwt clients and validated before a
// client record is created.
type RegistrationRequest struct {
	// RFC 7592 §2.2: client_id in the body must match the path, and the
	// presented client_secret is never allowed to replace the stored one.
	ClientID                string          `json:"client_id"`
	ClientSecret            string          `json:"client_secret"`
	RedirectURIs            []string        `json:"redirect_uris"`
	ClientName              string          `json:"client_name"`
	TokenEndpointAuthMethod string          `json:"token_endpoint_auth_method"`
	GrantTypes              []string        `json:"grant_types"`
	ResponseTypes           []string        `json:"response_types"`
	Scope                   string          `json:"scope"`
	JWKS                    json.RawMessage `json:"jwks"`
	JWKSURI                 string          `json:"jwks_uri"`
	// OIDC logout registration metadata (OIDC RP-Initiated / Front-Channel /
	// Back-Channel Logout).
	PostLogoutRedirectURIs            []string `json:"post_logout_redirect_uris"`
	FrontchannelLogoutURI             string   `json:"frontchannel_logout_uri"`
	FrontchannelLogoutSessionRequired bool     `json:"frontchannel_logout_session_required"`
	BackchannelLogoutURI              string   `json:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired  bool     `json:"backchannel_logout_session_required"`
}

// RegistrationResponse is the RFC 7591 §3.2.1 / RFC 7592 §3 response.
type RegistrationResponse struct {
	ClientID                          string   `json:"client_id"`
	ClientSecret                      string   `json:"client_secret,omitempty"`
	ClientSecretExpiresAt             int64    `json:"client_secret_expires_at"`
	RegistrationAccessToken           string   `json:"registration_access_token,omitempty"`
	RegistrationClientURI             string   `json:"registration_client_uri,omitempty"`
	RedirectURIs                      []string `json:"redirect_uris"`
	ClientName                        string   `json:"client_name,omitempty"`
	TokenEndpointAuthMethod           string   `json:"token_endpoint_auth_method"`
	GrantTypes                        []string `json:"grant_types"`
	ResponseTypes                     []string `json:"response_types"`
	Scope                             string   `json:"scope,omitempty"`
	PostLogoutRedirectURIs            []string `json:"post_logout_redirect_uris,omitempty"`
	FrontchannelLogoutURI             string   `json:"frontchannel_logout_uri,omitempty"`
	FrontchannelLogoutSessionRequired bool     `json:"frontchannel_logout_session_required,omitempty"`
	BackchannelLogoutURI              string   `json:"backchannel_logout_uri,omitempty"`
	BackchannelLogoutSessionRequired  bool     `json:"backchannel_logout_session_required,omitempty"`
}

const (
	maxRegisteredRedirectURIs = 10
	maxClientNameLen          = 128
)

// registrableGrants are the grants a dynamically registered client may hold.
// client_credentials is excluded on purpose: it would let any registrant mint
// machine tokens.
var registrableGrants = map[string]bool{
	GrantAuthorizationCode: true,
	GrantRefreshToken:      true,
	GrantDeviceCode:        true,
}

// Register validates and stores a new client. allowedScopes is the policy
// ceiling: a client may only be registered for scopes within it. No scope is
// granted unless the registration requests it. A high-entropy
// registration_access_token is minted here; only its digest is persisted and
// the plaintext token is shown exactly once in the response.
func (s *Service) Register(ctx context.Context, req RegistrationRequest, allowedScopes []string) (RegistrationResponse, error) {
	rec, err := s.buildRegisteredClient(req, allowedScopes, "")
	if err != nil {
		return RegistrationResponse{}, err
	}
	rawSecret := ""
	if !rec.Public && rec.AuthMethod != oauth.MethodPrivateKeyJWT {
		secRaw, err := s.rnd.Bytes(tokenBytes)
		if err != nil {
			return RegistrationResponse{}, oauth.ServerError(err)
		}
		rawSecret = hex.EncodeToString(secRaw)
		if rec.SecretHash, err = secret.Hash(s.rnd, rawSecret); err != nil {
			return RegistrationResponse{}, oauth.ServerError(err)
		}
		// A client_secret_jwt assertion is keyed by the issued secret itself,
		// so keep a copy alongside the argon2id verifier used by basic/post.
		if rec.AuthMethod == oauth.MethodClientSecretJWT {
			rec.ClientSecretJWT = rawSecret
		}
	}
	regRaw, err := s.rnd.Bytes(registrationTokenBytes)
	if err != nil {
		return RegistrationResponse{}, oauth.ServerError(err)
	}
	regToken := hex.EncodeToString(regRaw)
	rec.RegistrationTokenHash = registrationTokenDigest(regToken)

	// A 128-bit random id cannot collide in practice, so any error here
	// (including ErrConflict) is a server fault.
	if err := s.store.Clients().Create(ctx, rec); err != nil {
		return RegistrationResponse{}, oauth.ServerError(err)
	}
	resp := registrationResponse(rec, s.issuer, rawSecret, regToken)
	// 0 = the client_secret does not expire (RFC 7591 §3.2.1).
	resp.ClientSecretExpiresAt = 0
	return resp, nil
}

// buildRegisteredClient validates the registration metadata and returns the
// client record to store. An empty id mints a new one; a supplied id is used
// by RFC 7592 full replacement.
func (s *Service) buildRegisteredClient(req RegistrationRequest, allowedScopes []string, id string) (oauth.Client, error) {
	if len(req.RedirectURIs) == 0 {
		return oauth.Client{}, oauth.InvalidRedirectURI("redirect_uris is required")
	}
	if len(req.RedirectURIs) > maxRegisteredRedirectURIs {
		return oauth.Client{}, oauth.InvalidRedirectURI("too many redirect_uris")
	}
	for _, u := range req.RedirectURIs {
		if err := s.validateRegisteredRedirect(u); err != nil {
			return oauth.Client{}, err
		}
	}
	if err := oauth.ValidateLogoutMetadata(oauth.Client{
		PostLogoutRedirectURIs:            req.PostLogoutRedirectURIs,
		FrontchannelLogoutURI:             req.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: req.FrontchannelLogoutSessionRequired,
		BackchannelLogoutURI:              req.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:  req.BackchannelLogoutSessionRequired,
	}); err != nil {
		return oauth.Client{}, err
	}
	if len(req.ClientName) > maxClientNameLen {
		return oauth.Client{}, oauth.InvalidClientMetadata("client_name is too long")
	}

	method := req.TokenEndpointAuthMethod
	if method == "" {
		method = MethodBasic // RFC 7591 default is client_secret_basic
	}
	switch method {
	case MethodBasic, MethodPost, "none", oauth.MethodPrivateKeyJWT, oauth.MethodClientSecretJWT:
	default:
		return oauth.Client{}, oauth.InvalidClientMetadata("token_endpoint_auth_method is not supported")
	}

	grants := req.GrantTypes
	if len(grants) == 0 {
		grants = []string{GrantAuthorizationCode}
	}
	seen := map[string]bool{}
	for _, g := range grants {
		if !registrableGrants[g] || seen[g] {
			return oauth.Client{}, oauth.InvalidClientMetadata("grant_types contains an unsupported or repeated value")
		}
		seen[g] = true
	}
	for _, rt := range req.ResponseTypes {
		if rt != "code" {
			return oauth.Client{}, oauth.InvalidClientMetadata("only response_type code is supported")
		}
	}
	if seen[GrantRefreshToken] && !seen[GrantAuthorizationCode] && !seen[GrantDeviceCode] {
		return oauth.Client{}, oauth.InvalidClientMetadata("refresh_token requires another grant")
	}

	var scopes []string
	if req.Scope != "" {
		allowed := map[string]bool{}
		for _, a := range allowedScopes {
			allowed[a] = true
		}
		for _, tok := range strings.Split(req.Scope, " ") {
			if tok == "" || !validScopeToken(tok) || !allowed[tok] {
				return oauth.Client{}, oauth.InvalidClientMetadata("scope is malformed or not permitted")
			}
			scopes = append(scopes, tok)
		}
	}

	if id == "" {
		idRaw, err := s.rnd.Bytes(16)
		if err != nil {
			return oauth.Client{}, oauth.ServerError(err)
		}
		id = "dyn-" + hex.EncodeToString(idRaw)
	}
	rec := oauth.Client{
		ID:                                id,
		Name:                              req.ClientName,
		AuthMethod:                        method,
		Public:                            method == "none",
		RedirectURIs:                      req.RedirectURIs,
		Scopes:                            scopes,
		GrantTypes:                        grants,
		JWKS:                              string(req.JWKS),
		JWKSURI:                           req.JWKSURI,
		PostLogoutRedirectURIs:            req.PostLogoutRedirectURIs,
		FrontchannelLogoutURI:             req.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: req.FrontchannelLogoutSessionRequired,
		BackchannelLogoutURI:              req.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:  req.BackchannelLogoutSessionRequired,
	}
	if err := jwtassert.ValidateClientRegistration(rec); err != nil {
		return oauth.Client{}, err
	}
	return rec, nil
}

// validateRegisteredRedirect applies the registration-time redirect rules: an
// absolute URI without fragment or userinfo; https, an RFC 8252 loopback
// http literal, or a private-use scheme.
func (s *Service) validateRegisteredRedirect(raw string) error {
	bad := func(msg string) error { return oauth.InvalidRedirectURI(msg) }
	if raw == "" || strings.ContainsAny(raw, "#\x00\r\n \t") {
		return bad("redirect_uri must not be empty or contain a fragment or whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.User != nil {
		return bad("redirect_uri must be an absolute URI without userinfo")
	}
	if !oauth.RedirectSchemeAllowed(raw, s.insecure) {
		return bad("redirect_uri scheme or host is not allowed")
	}
	return nil
}
