// Package conformance implements the shared contract's test-mode SUT seed
// (contract/sut-interface.md): loading and strictly validating the seed file,
// and applying it to a store before the server reports ready.
//
// It is only reachable when OAUTH2_CONFORMANCE_MODE=1 (see internal/config);
// nothing here is wired into a normal start.
package conformance

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/jwtassert"
	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"gopkg.in/yaml.v3"
)

// Seed mirrors schemas/seed.schema.json of the pinned contract.
type Seed struct {
	Issuer      string       `yaml:"issuer"`
	SigningKeys []SigningKey `yaml:"signingKeys"`
	Clients     []Client     `yaml:"clients"`
	Users       []User       `yaml:"users"`
	// MTLS is the optional SUT interface v2 `mtls` trust anchor.
	MTLS *MTLS `yaml:"mtls"`
	// SeedVersion is the additive Seed v1 version marker. Absent means 1
	// (per schemas/seed.schema.json); any explicit other value is rejected.
	SeedVersion *int `yaml:"seed_version"`
	// ProtectedResources is the strictly validated SUT interface v2
	// protected-resource registry (contract §2b, RFC 9728 §3.1). Entries are
	// kept for the RFC 9728 metadata handlers and the later allowed_clients
	// check; no global resource rejection is applied here.
	ProtectedResources []ProtectedResource `yaml:"protected_resources"`
}

// ProtectedResource is one seeded RFC 9728 protected resource. Resource is
// an absolute http(s) URI with a non-empty path and no query or fragment; its
// path is the exact RFC 9728 §3.1 path-insertion key.
type ProtectedResource struct {
	Resource       string           `yaml:"resource"`
	Scopes         StrictStringList `yaml:"scopes"`
	AllowedClients StrictStringList `yaml:"allowed_clients"`
}

// ProtectedResourcePattern matches the seed schema's resource pattern: an
// absolute HTTP(S) URI with authority, a non-root, non-empty path and neither
// query nor fragment.
var ProtectedResourcePattern = regexp.MustCompile(`^https?://[^/?#\s]+/[^/?#\s][^#\s]*$`)

// ProtectedResourcePathKey derives the RFC 9728 §3.1 path-insertion key from a
// resource identifier. The mux decodes escapes and cleans dot segments from
// request paths, so only canonical URL paths round-trip to their identifier.
// Seed validation and the handlers share this function: both fail closed.
func ProtectedResourcePathKey(resource string) (string, bool) {
	if !ProtectedResourcePattern.MatchString(resource) {
		return "", false
	}
	u, err := url.Parse(resource)
	if err != nil || u.Path == "" || u.Path == "/" {
		return "", false
	}
	// EscapedPath differs from Path when the URL contains percent escapes;
	// accepting those would alias another resource's lookup key.
	if u.EscapedPath() != u.Path || u.Path != path.Clean(u.Path) {
		return "", false
	}
	key := strings.TrimPrefix(u.Path, "/")
	if key == "" || key == "." || key == ".." || strings.HasPrefix(key, "../") {
		return "", false
	}
	return key, true
}

// acrValuesSupported returns the deduplicated, first-seen-order union of
// users[].acr_levels. It is wiring only: discovery publication belongs to a
// later slice.
func (s *Seed) ACRValuesSupported() []string {
	out := make([]string, 0)
	seen := make(map[string]bool)
	for _, u := range s.Users {
		for _, acr := range u.ACRLevels {
			if !seen[acr] {
				seen[acr] = true
				out = append(out, acr)
			}
		}
	}
	return out
}

// StrictStringList is a YAML string sequence that rejects implicit scalar
// coercion: yaml.v3 would otherwise silently turn [123], [true] or [null]
// into strings.
type StrictStringList []string

func (s *StrictStringList) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.SequenceNode {
		return fmt.Errorf("must be a sequence of strings")
	}
	out := make([]string, 0, len(n.Content))
	for _, item := range n.Content {
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" {
			return fmt.Errorf("sequence items must be strings")
		}
		out = append(out, item.Value)
	}
	*s = out
	return nil
}

// MTLS carries the public CA certificate the mTLS listener trusts for client
// certificates (contract section 7.6). The seed never carries a private key.
type MTLS struct {
	ClientCA string `yaml:"client_ca"`
}

// SigningKey names a key the SUT must provision. The seed carries no key
// material.
type SigningKey struct {
	KID string `yaml:"kid"`
	Alg string `yaml:"alg"`
	Use string `yaml:"use"`
}

// Client is a seeded client.
type Client struct {
	ClientID                string         `yaml:"client_id"`
	Name                    *string        `yaml:"name"`
	ClientSecret            string         `yaml:"client_secret"`
	TokenEndpointAuthMethod string         `yaml:"token_endpoint_auth_method"`
	Public                  bool           `yaml:"public"`
	RedirectURIs            []string       `yaml:"redirect_uris"`
	Scopes                  []string       `yaml:"scopes"`
	GrantTypes              []string       `yaml:"grant_types"`
	AllowedActors           []string       `yaml:"allowed_actors"`
	JWKS                    map[string]any `yaml:"jwks"`
	JWKSURI                 string         `yaml:"jwks_uri"`
	// TLSClientAuthSubjectDN and TLSClientCertificateBoundAccessTokens are the
	// RFC 8705 registration metadata (contract section 7.6).
	TLSClientAuthSubjectDN                string `yaml:"tls_client_auth_subject_dn"`
	TLSClientCertificateBoundAccessTokens bool   `yaml:"tls_client_certificate_bound_access_tokens"`
	// OIDC logout registration metadata (contract's examples/seed-logout.yaml).
	PostLogoutRedirectURIs            []string `yaml:"post_logout_redirect_uris"`
	FrontchannelLogoutURI             string   `yaml:"frontchannel_logout_uri"`
	FrontchannelLogoutSessionRequired bool     `yaml:"frontchannel_logout_session_required"`
	BackchannelLogoutURI              string   `yaml:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired  bool     `yaml:"backchannel_logout_session_required"`
}

// User is a seeded resource owner.
type User struct {
	Username           string   `yaml:"username"`
	Password           string   `yaml:"password"`
	Email              *string  `yaml:"email"`
	Scopes             []string `yaml:"scopes"`
	AutoApproveClients []string `yaml:"auto_approve_clients"`
	// ACRLevels is accepted and ignored in G-10 (ACR behavior is G-11).
	ACRLevels StrictStringList `yaml:"acr_levels"`
}

var algPattern = regexp.MustCompile(`^(RS|ES|PS|HS)[0-9]{3}$`)

// defaultClientScope is applied to a client that seeds no scopes so the
// token-lifecycle scenarios requesting `openid`/`read` resolve. It mirrors the
// Rust reference's DEFAULT_CLIENT_SCOPE; a client that seeds its own scopes
// keeps them verbatim.
var defaultClientScope = []string{"openid", "read"}

var validGrantTypes = map[string]bool{
	"authorization_code": true,
	"refresh_token":      true,
	"client_credentials": true,
	"urn:ietf:params:oauth:grant-type:device_code":    true,
	"urn:ietf:params:oauth:grant-type:token-exchange": true,
	"urn:ietf:params:oauth:grant-type:jwt-bearer":     true,
}

// LoadSeed reads and validates the seed file at path (YAML or JSON). It
// rejects every violation of the contract schema inside recognised sections
// and refuses inputs the schema permits but that cannot be applied
// unambiguously (duplicate identities, dangling auto-approve references, a
// confidential client with no credential). Unknown top-level sections are
// ignored with a warning (D-SEED-2); recognised sections stay fail-closed. It
// never returns a partial seed.
func LoadSeed(path string) (*Seed, error) {
	// #nosec G304 -- the seed path is operator configuration, not request input.
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("conformance seed: %w", err)
	}
	defer f.Close()

	dec := yaml.NewDecoder(f)
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("conformance seed: file is empty")
		}
		return nil, fmt.Errorf("conformance seed: %w", err)
	}

	// Reject a multi-document stream up front, before any pruning, so a second
	// document never silently loads and a partial seed is never returned. This
	// must run against the original file decoder: re-encoded bytes are always a
	// single document.
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		// A malformed second document also lands here (Decode returns a parse
		// error rather than io.EOF), which is exactly what we want: fail closed.
		return nil, errors.New("conformance seed: must contain exactly one document")
	}

	// D-SEED-2: drop unknown top-level sections (warn once, name them) before
	// strict decoding, so a future v2 field never aborts startup while an
	// unknown key inside a recognised section still fails closed.
	dropUnknownTopLevel(&doc)

	// Re-encode the pruned document and strict-decode it so KnownFields applies
	// to every recognised section's nested keys.
	raw, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, fmt.Errorf("conformance seed: %w", err)
	}
	strict := yaml.NewDecoder(bytes.NewReader(raw))
	strict.KnownFields(true)
	var seed Seed
	if err := strict.Decode(&seed); err != nil {
		return nil, fmt.Errorf("conformance seed: %w", err)
	}

	if err := seed.validate(); err != nil {
		return nil, fmt.Errorf("conformance seed: %w", err)
	}
	return &seed, nil
}

func (s *Seed) validate() error {
	if s.SeedVersion != nil && *s.SeedVersion != 1 {
		return fmt.Errorf("seed_version %d is not supported (only 1, or absent)", *s.SeedVersion)
	}
	u, err := url.Parse(s.Issuer)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("issuer %q must be an absolute http(s) URL", s.Issuer)
	}
	if len(s.Clients) == 0 {
		return errors.New("clients must contain at least one client")
	}
	if len(s.Users) == 0 {
		return errors.New("users must contain at least one user")
	}

	for i, k := range s.SigningKeys {
		if k.KID == "" {
			return fmt.Errorf("signingKeys[%d].kid is required", i)
		}
		if !algPattern.MatchString(k.Alg) {
			return fmt.Errorf("signingKeys[%d].alg %q is not a JWS algorithm of the form RS256", i, k.Alg)
		}
		if k.Use != "" && k.Use != "sig" {
			return fmt.Errorf("signingKeys[%d].use must be sig", i)
		}
	}

	if s.MTLS != nil {
		if !strings.HasPrefix(s.MTLS.ClientCA, "-----BEGIN CERTIFICATE-----") || strings.Contains(s.MTLS.ClientCA, "PRIVATE KEY") {
			return errors.New("mtls.client_ca must be a PEM CA certificate and must not contain a private key")
		}
		if _, err := mtls.ParseCAPool([]byte(s.MTLS.ClientCA)); err != nil {
			return fmt.Errorf("mtls.client_ca: %w", err)
		}
	}

	clientIDs := make(map[string]bool, len(s.Clients))
	for i, c := range s.Clients {
		if err := c.validate(); err != nil {
			return fmt.Errorf("clients[%d]: %w", i, err)
		}
		if clientIDs[c.ClientID] {
			return fmt.Errorf("clients[%d]: duplicate client_id %q", i, c.ClientID)
		}
		clientIDs[c.ClientID] = true
	}

	usernames := make(map[string]bool, len(s.Users))
	for i, usr := range s.Users {
		if usr.Username == "" {
			return fmt.Errorf("users[%d].username is required", i)
		}
		if usr.Password == "" {
			return fmt.Errorf("users[%d].password is required", i)
		}
		if usr.Email != nil && len(*usr.Email) < 3 {
			return fmt.Errorf("users[%d].email is too short", i)
		}
		if usernames[usr.Username] {
			return fmt.Errorf("users[%d]: duplicate username %q", i, usr.Username)
		}
		usernames[usr.Username] = true
		for _, id := range usr.AutoApproveClients {
			if !clientIDs[id] {
				return fmt.Errorf("users[%d].auto_approve_clients names unknown client %q", i, id)
			}
		}
		for _, acr := range usr.ACRLevels {
			if acr == "" {
				return fmt.Errorf("users[%d].acr_levels must not contain an empty value", i)
			}
		}
	}

	// RFC 9728 §3.1: the path-insertion key must be unambiguous. Refuse both
	// duplicate resource URIs and two entries sharing a normalized path, so a
	// lookup can never silently overwrite one or fall back to the root.
	resources := make(map[string]bool, len(s.ProtectedResources))
	paths := make(map[string]string, len(s.ProtectedResources))
	for i, pr := range s.ProtectedResources {
		key, canonical := ProtectedResourcePathKey(pr.Resource)
		if !canonical {
			return fmt.Errorf("protected_resources[%d].resource %q must be a canonical absolute http(s) URI with a non-root path, no query, no dot segments, no percent escapes and no fragment", i, pr.Resource)
		}
		// Contract §2b: both arrays may be empty; only blank items are
		// invalid (schema items have minLength 1).
		for _, scope := range pr.Scopes {
			if scope == "" {
				return fmt.Errorf("protected_resources[%d].scopes must not contain an empty scope", i)
			}
		}
		for _, id := range pr.AllowedClients {
			if id == "" {
				return fmt.Errorf("protected_resources[%d].allowed_clients must not contain an empty client id", i)
			}
		}
		if resources[pr.Resource] {
			return fmt.Errorf("protected_resources[%d]: duplicate resource %q", i, pr.Resource)
		}
		resources[pr.Resource] = true
		if prev, ok := paths[key]; ok {
			return fmt.Errorf("protected_resources[%d]: ambiguous path insertion key %q shared by %q and %q", i, key, prev, pr.Resource)
		}
		paths[key] = pr.Resource
	}
	return nil
}

func (c Client) validate() error {
	if c.ClientID == "" {
		return errors.New("client_id is required")
	}
	if c.Name != nil && *c.Name == "" {
		return errors.New("name must not be empty")
	}
	if len(c.RedirectURIs) == 0 {
		return errors.New("redirect_uris must contain at least one URI")
	}
	for _, r := range c.RedirectURIs {
		if r == "" {
			return errors.New("redirect_uris must not contain an empty URI")
		}
		// Scheme class only; plain-http policy is enforced at match time.
		if !oauth.RedirectSchemeAllowed(r, true) {
			return errors.New("redirect_uris contains a URI with a disallowed scheme or form")
		}
	}
	for _, sc := range c.Scopes {
		if sc == "" {
			return errors.New("scopes must not contain an empty scope")
		}
	}
	for _, g := range c.GrantTypes {
		if !validGrantTypes[g] {
			return fmt.Errorf("unsupported grant type %q", g)
		}
	}

	switch c.TokenEndpointAuthMethod {
	case "", "none", "client_secret_basic", "client_secret_post", oauth.MethodPrivateKeyJWT, oauth.MethodClientSecretJWT, oauth.MethodTLSClientAuth:
	default:
		return fmt.Errorf("token_endpoint_auth_method %q is not none, client_secret_basic, client_secret_post, private_key_jwt, client_secret_jwt or tls_client_auth", c.TokenEndpointAuthMethod)
	}
	if c.TokenEndpointAuthMethod != oauth.MethodTLSClientAuth && (c.TLSClientAuthSubjectDN != "" || c.TLSClientCertificateBoundAccessTokens) {
		return errors.New("tls_client_auth_subject_dn and tls_client_certificate_bound_access_tokens require token_endpoint_auth_method tls_client_auth")
	}
	if err := oauth.ValidateLogoutMetadata(oauth.Client{
		PostLogoutRedirectURIs: c.PostLogoutRedirectURIs,
		FrontchannelLogoutURI:  c.FrontchannelLogoutURI, FrontchannelLogoutSessionRequired: c.FrontchannelLogoutSessionRequired,
		BackchannelLogoutURI: c.BackchannelLogoutURI, BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
	}); err != nil {
		return fmt.Errorf("logout metadata: %w", err)
	}

	if c.Public {
		if c.ClientSecret != "" {
			return errors.New("a public client must not have a client_secret")
		}
		if c.TokenEndpointAuthMethod != "" && c.TokenEndpointAuthMethod != "none" {
			return errors.New("a public client must use token_endpoint_auth_method none")
		}
		return nil
	}

	// Beyond the schema: a confidential client has exactly one credential and a
	// matching method, so a seed can never create an unauthenticated
	// "confidential" client or a secret nothing will check.
	method := c.TokenEndpointAuthMethod
	switch {
	case method == oauth.MethodTLSClientAuth:
		if c.ClientSecret != "" || len(c.JWKS) > 0 || c.JWKSURI != "" {
			return errors.New("tls_client_auth client must not have a client_secret or jwks")
		}
		if _, err := mtls.ParseDN(c.TLSClientAuthSubjectDN); err != nil {
			return fmt.Errorf("tls_client_auth requires a valid RFC 4514 tls_client_auth_subject_dn: %w", err)
		}
	case method == oauth.MethodPrivateKeyJWT:
		if c.ClientSecret != "" {
			return errors.New("private_key_jwt client must not have a client_secret")
		}
		if len(c.JWKS) == 0 && c.JWKSURI == "" {
			return errors.New("private_key_jwt requires jwks or jwks_uri")
		}
		raw, err := json.Marshal(c.JWKS)
		if err != nil {
			return fmt.Errorf("encode jwks: %w", err)
		}
		if err := jwtassert.ValidateClientRegistration(oauth.Client{
			AuthMethod: method, JWKS: string(raw), JWKSURI: c.JWKSURI,
		}); err != nil {
			return fmt.Errorf("private_key_jwt client metadata: %w", err)
		}
	case method == "client_secret_basic" || method == "client_secret_post" || method == oauth.MethodClientSecretJWT:
		if c.ClientSecret == "" {
			return fmt.Errorf("token_endpoint_auth_method %s requires client_secret", method)
		}
		if method == oauth.MethodClientSecretJWT && (len(c.JWKS) > 0 || c.JWKSURI != "") {
			return fmt.Errorf("%s must not carry jwks or jwks_uri", method)
		}
	case c.ClientSecret != "":
		return errors.New("client_secret requires token_endpoint_auth_method client_secret_basic, client_secret_post or client_secret_jwt")
	default:
		return errors.New("a client with no client_secret must set public: true")
	}
	return nil
}

// approvableScopes is the scope set a seeded approval covers: the client's
// scopes, limited to the user's scopes when the user has any (a user with no
// scopes places no restriction, matching authcode.CheckUserScope).
func approvableScopes(client, user []string) []string {
	if len(user) == 0 {
		return append([]string(nil), client...)
	}
	allowed := make(map[string]bool, len(user))
	for _, s := range user {
		allowed[s] = true
	}
	out := []string{}
	for _, s := range client {
		if allowed[s] {
			out = append(out, s)
		}
	}
	return out
}

// Apply writes the seed to st in one transaction, hashing every secret and
// password, so a failure leaves nothing behind. Registered redirect URIs are
// stored verbatim. Signing keys are not applied here: the seed carries no key
// material and key provisioning belongs to the Signer.
func Apply(ctx context.Context, st oauth.Store, rnd oauth.Random, seed *Seed) error {
	return st.WithTx(ctx, func(ctx context.Context, tx oauth.Repositories) error {
		clientScopes := make(map[string][]string, len(seed.Clients))
		for _, c := range seed.Clients {
			scopes := c.Scopes
			if len(scopes) == 0 {
				scopes = defaultClientScope
			}
			clientScopes[c.ClientID] = scopes
			rec := oauth.Client{
				ID:           c.ClientID,
				Public:       c.Public,
				AuthMethod:   c.TokenEndpointAuthMethod,
				RedirectURIs: c.RedirectURIs,
				Scopes:       scopes,
				GrantTypes:   c.GrantTypes,

				AllowedActors: c.AllowedActors,
			}
			if c.Name != nil {
				rec.Name = *c.Name
			}
			if rec.AuthMethod == "" {
				rec.AuthMethod = "none"
			}
			if len(c.JWKS) > 0 {
				raw, err := json.Marshal(c.JWKS)
				if err != nil {
					return fmt.Errorf("seed client %q jwks: %w", c.ClientID, err)
				}
				rec.JWKS = string(raw)
			}
			rec.JWKSURI = c.JWKSURI
			rec.TLSClientAuthSubjectDN = c.TLSClientAuthSubjectDN
			rec.TLSClientCertificateBoundAccessTokens = c.TLSClientCertificateBoundAccessTokens
			rec.PostLogoutRedirectURIs = c.PostLogoutRedirectURIs
			rec.FrontchannelLogoutURI = c.FrontchannelLogoutURI
			rec.FrontchannelLogoutSessionRequired = c.FrontchannelLogoutSessionRequired
			rec.BackchannelLogoutURI = c.BackchannelLogoutURI
			rec.BackchannelLogoutSessionRequired = c.BackchannelLogoutSessionRequired
			if c.ClientSecret != "" {
				h, err := secret.Hash(rnd, c.ClientSecret)
				if err != nil {
					return fmt.Errorf("hash secret of client %q: %w", c.ClientID, err)
				}
				rec.SecretHash = h
				// client_secret_jwt signs with the issued secret itself; the
				// argon2id hash is one-way and cannot key the HMAC.
				if rec.AuthMethod == oauth.MethodClientSecretJWT {
					rec.ClientSecretJWT = c.ClientSecret
				}
			}
			if err := tx.Clients().Create(ctx, rec); err != nil {
				return fmt.Errorf("seed client %q: %w", c.ClientID, err)
			}
		}
		for _, u := range seed.Users {
			idBytes, err := rnd.Bytes(16)
			if err != nil {
				return fmt.Errorf("generate id of user %q: %w", u.Username, err)
			}
			h, err := secret.Hash(rnd, u.Password)
			if err != nil {
				return fmt.Errorf("hash password of user %q: %w", u.Username, err)
			}
			rec := oauth.User{
				ID:           "user-" + hex.EncodeToString(idBytes),
				Username:     u.Username,
				PasswordHash: h,
				Scopes:       u.Scopes,
				ACRLevels:    []string(u.ACRLevels),
			}
			if u.Email != nil {
				rec.Email = *u.Email
			}
			if err := tx.Users().Create(ctx, rec); err != nil {
				return fmt.Errorf("seed user %q: %w", u.Username, err)
			}
			// auto_approve_clients become explicit approval rows, scoped to
			// what the client may request and the user may grant.
			for _, id := range u.AutoApproveClients {
				ap := oauth.Approval{
					UserID: rec.ID, ClientID: id,
					Scopes:    approvableScopes(clientScopes[id], u.Scopes),
					GrantedAt: time.Now().UTC(),
				}
				if err := tx.Approvals().Put(ctx, ap); err != nil {
					return fmt.Errorf("seed approval of client %q for user %q: %w", id, u.Username, err)
				}
			}
		}
		return nil
	})
}
