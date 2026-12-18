// Package config loads and validates server configuration from the
// environment. Validation is fail-closed: a missing, malformed or insecure
// value aborts startup with every problem listed, and nothing degrades to a
// default that weakens security.
package config

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/mtls"
)

// Environment names the deployment class, which selects how strict the
// validation is.
type Environment string

// Supported environments.
const (
	EnvDevelopment Environment = "development"
	EnvTest        Environment = "test"
	EnvProduction  Environment = "production"
)

// MemoryDSN is the process-local SQLite database. It is the default outside
// production and is rejected in production, where state must survive restarts
// and be shared between replicas.
const MemoryDSN = ":memory:"

const (
	defaultAddr = "127.0.0.1:8080"
	// minSessionSecretLen is the minimum length in bytes for the cookie/session
	// secret.
	minSessionSecretLen = 32
	// minDPoPNonceSecretLen is the minimum length in bytes of the DPoP nonce
	// HMAC secret.
	minDPoPNonceSecretLen = 32

	// Defaults for the HTTP server limits. The largest expected request is a
	// small form body, so these are generous for normal clients; operators
	// behind slow proxies can raise them deliberately.
	defaultReadTimeout    = 30 * time.Second
	defaultWriteTimeout   = 60 * time.Second
	defaultIdleTimeout    = 120 * time.Second
	defaultMaxHeaderBytes = 32 << 10
)

// Config is the validated runtime configuration.
type Config struct {
	Environment Environment
	Addr        string

	// Issuer is the exact issuer identifier advertised to clients (and put in
	// RFC 9207 iss). It is never normalized.
	Issuer string

	// SigningKeyFile is the path of the persisted token-signing key. Key
	// parsing, rotation and kid assignment belong to the Signer; config only
	// guarantees the file exists, is a regular file and is non-empty so the
	// server never starts with a key it would have to invent.
	SigningKeyFile string
	SessionSecret  Secret

	StorageDSN string
	// StorageDriver selects the tested SQLite or PostgreSQL adapter.
	StorageDriver string
	// MetricsEnabled exposes /metrics on the configured listener when opted in.
	MetricsEnabled bool

	CookieSecure           bool
	AllowInsecureRedirects bool

	// HTTP server limits: whole-request read, response write and keep-alive
	// idle durations, and the maximum request header size in bytes.
	ReadTimeout    time.Duration
	WriteTimeout   time.Duration
	IdleTimeout    time.Duration
	MaxHeaderBytes int

	// ConformanceMode enables the contract's test-mode SUT interface. It is
	// off unless explicitly set, and refused in production.
	ConformanceMode bool
	ConformanceSeed string

	// DynamicRegistration mounts open RFC 7591 registration. It is off by
	// default, implied by conformance mode, and refused in production until
	// an initial-access-token policy is approved.
	DynamicRegistration bool

	// MaxConcurrentHashes bounds concurrent password-hash computations per
	// process (OAUTH2_MAX_CONCURRENT_HASHES). 0 selects the default (one per
	// CPU); a negative value disables the bound.
	MaxConcurrentHashes int
	// AuthFailureLimit is the per-identifier failed-authentication budget per
	// minute (OAUTH2_AUTH_FAILURES_PER_MINUTE). 0 selects the default (10); a
	// negative value disables it. Both are per process.
	AuthFailureLimit int

	// DPoPNonce selects RFC 9449 §8–9 server nonces (OAUTH2_DPOP_NONCE):
	// off (default), token (token endpoint only) or all (token endpoint and
	// protected resources). DPoPNonceSecret (OAUTH2_DPOP_NONCE_SECRET) keys the
	// stateless nonce MAC; it is required whenever nonces are on, is never
	// derived from the session secret and is never printed.
	DPoPNonce       DPoPNonceMode
	DPoPNonceSecret Secret

	// AuthorizationDetailsTypes are the RFC 9396 types accepted beyond the
	// always-supported "openid" (OAUTH2_AUTHORIZATION_DETAILS_TYPES, space- or
	// comma-separated). Empty by default.
	AuthorizationDetailsTypes []string
	// ACRValuesSupported is the optional ACR value set
	// (OAUTH2_ACR_VALUES_SUPPORTED, comma- or space-separated). Parsed and
	// validated here as preparation; publication in discovery is owned by a
	// later slice. When unset in conformance mode the seeded users'
	// acr_levels union is used instead.
	ACRValuesSupported []string
	// RequireSignedRequestObject is the server-wide RFC 9101 §10.5 policy
	// (OAUTH2_REQUIRE_SIGNED_REQUEST_OBJECT, default false).
	RequireSignedRequestObject bool

	// Native RFC 8705 mutual-TLS listener. It is off unless MTLSAddr
	// (OAUTH2_MTLS_ADDR) is set; then OAUTH2_MTLS_CERT / OAUTH2_MTLS_KEY (the
	// server certificate), OAUTH2_MTLS_CLIENT_CA_FILE (the PEM CA client
	// certificates must chain to) and OAUTH2_MTLS_BASE_URL (the https origin
	// clients reach it at) are all required. In conformance mode the CA may
	// instead come from the seed's mtls.client_ca, in which case the file must
	// not be set. Client certificates are only ever read from this listener's
	// TLS connections, never from proxy headers.
	MTLSAddr         string
	MTLSCert         string
	MTLSKey          string
	MTLSClientCAFile string
	MTLSBaseURL      string

	// SocialDefaultReturnTo overrides the post-login destination when a login
	// request carries no return_to. Conformance mode only; still re-validated
	// against the same-origin rule at request time.
	SocialDefaultReturnTo string

	// ProviderEndpoints contains conformance-mode-only endpoint overrides.
	// Never populated outside conformance mode; see ProviderEndpointURLs.
	ProviderEndpoints ProviderEndpoints
}

// ProviderEndpointURLs are conformance-mode overrides for one provider's
// authorize, token and userinfo endpoints. Production always uses the fixed
// public endpoints in the social registry.
type ProviderEndpointURLs struct {
	Authorize string
	Token     string
	Userinfo  string
}

// ProviderEndpoints holds the active conformance-mode endpoint overrides keyed
// by provider name. It is empty unless every override passed validation.
type ProviderEndpoints map[string]ProviderEndpointURLs

// ProviderBaseURLConfigurable reports whether the conformance-mode endpoint
// overrides are active, the promise advertised by /conformance/capabilities.
func (c Config) ProviderBaseURLConfigurable() bool { return len(c.ProviderEndpoints) > 0 }

// MTLSEnabled reports whether the native mTLS listener is configured.
func (c Config) MTLSEnabled() bool { return c.MTLSAddr != "" }

// DPoPNonceMode says where DPoP server nonces are required.
type DPoPNonceMode string

// Supported DPoP nonce modes.
const (
	DPoPNonceOff   DPoPNonceMode = "off"
	DPoPNonceToken DPoPNonceMode = "token"
	DPoPNonceAll   DPoPNonceMode = "all"
)

// Load reads configuration through getenv (os.Getenv when nil) and validates
// it. On any problem it returns a zero Config and an error naming every
// offending variable.
func Load(getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	get := func(key string) string { return strings.TrimSpace(getenv(key)) }

	var problems []string
	fail := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	cfg := Config{
		Environment:    Environment(strings.ToLower(get("OAUTH2_ENVIRONMENT"))),
		Addr:           get("OAUTH2_ADDR"),
		Issuer:         get("OAUTH2_ISSUER"),
		SigningKeyFile: get("OAUTH2_SIGNING_KEY_FILE"),
		// The secret is deliberately not trimmed: whitespace is part of it.
		SessionSecret:   Secret(getenv("OAUTH2_SESSION_SECRET")),
		StorageDSN:      get("OAUTH2_STORAGE_DSN"),
		ConformanceSeed: get("OAUTH2_CONFORMANCE_SEED"),
	}

	// An unset environment is the strict one: relaxed behavior requires an
	// explicit development or test value.
	if cfg.Environment == "" {
		cfg.Environment = EnvProduction
	}
	switch cfg.Environment {
	case EnvDevelopment, EnvTest, EnvProduction:
	default:
		fail("OAUTH2_ENVIRONMENT must be development, test or production (got %q)", string(cfg.Environment))
	}
	production := cfg.Environment == EnvProduction

	if cfg.Addr == "" {
		cfg.Addr = defaultAddr
	}

	// Issuer.
	if err := validateIssuer(cfg.Issuer, production); err != nil {
		fail("OAUTH2_ISSUER %v", err)
	}

	// Signing key: the server must never generate one per start.
	if err := validateKeyFile(cfg.SigningKeyFile); err != nil {
		fail("OAUTH2_SIGNING_KEY_FILE %v", err)
	}

	// Session secret.
	switch n := len(cfg.SessionSecret); {
	case n == 0:
		fail("OAUTH2_SESSION_SECRET is required")
	case n < minSessionSecretLen:
		fail("OAUTH2_SESSION_SECRET must be at least %d bytes (got %d)", minSessionSecretLen, n)
	}

	// DPoP server nonces. The secret is a dedicated one: reusing the session
	// secret would let a leak of either weaken the other.
	cfg.DPoPNonce = DPoPNonceMode(strings.ToLower(get("OAUTH2_DPOP_NONCE")))
	cfg.DPoPNonceSecret = Secret(getenv("OAUTH2_DPOP_NONCE_SECRET"))
	switch cfg.DPoPNonce {
	case "":
		cfg.DPoPNonce = DPoPNonceOff
	case DPoPNonceOff, DPoPNonceToken, DPoPNonceAll:
	default:
		fail("OAUTH2_DPOP_NONCE must be off, token or all (got %q)", string(cfg.DPoPNonce))
		cfg.DPoPNonce = DPoPNonceOff
	}
	switch n := len(cfg.DPoPNonceSecret); {
	case cfg.DPoPNonce == DPoPNonceOff:
		if n > 0 {
			fail("OAUTH2_DPOP_NONCE_SECRET is set but OAUTH2_DPOP_NONCE is off; refusing to ignore it silently")
		}
	case n == 0:
		fail("OAUTH2_DPOP_NONCE_SECRET is required when OAUTH2_DPOP_NONCE is %s", string(cfg.DPoPNonce))
	case n < minDPoPNonceSecretLen:
		fail("OAUTH2_DPOP_NONCE_SECRET must be at least %d bytes (got %d)", minDPoPNonceSecretLen, n)
	case cfg.DPoPNonceSecret == cfg.SessionSecret:
		fail("OAUTH2_DPOP_NONCE_SECRET must differ from OAUTH2_SESSION_SECRET")
	}

	// Secure-by-default switches.
	var err error
	if cfg.CookieSecure, err = boolEnv(get("OAUTH2_COOKIE_SECURE"), true); err != nil {
		fail("OAUTH2_COOKIE_SECURE %v", err)
	}
	if cfg.AllowInsecureRedirects, err = boolEnv(get("OAUTH2_ALLOW_INSECURE_REDIRECTS"), false); err != nil {
		fail("OAUTH2_ALLOW_INSECURE_REDIRECTS %v", err)
	}
	if cfg.MetricsEnabled, err = boolEnv(get("OAUTH2_METRICS_ENABLED"), false); err != nil {
		fail("OAUTH2_METRICS_ENABLED %v", err)
	}

	// Throttling. Test-mode conformance runs hammer endpoints from one
	// source, so they default to unthrottled unless a value is set.
	limitDefault := 0
	if get("OAUTH2_CONFORMANCE_MODE") == "1" {
		limitDefault = -1
	}
	if cfg.MaxConcurrentHashes, err = intEnv(get("OAUTH2_MAX_CONCURRENT_HASHES"), limitDefault); err != nil {
		fail("OAUTH2_MAX_CONCURRENT_HASHES %v", err)
	}
	if cfg.AuthFailureLimit, err = intEnv(get("OAUTH2_AUTH_FAILURES_PER_MINUTE"), limitDefault); err != nil {
		fail("OAUTH2_AUTH_FAILURES_PER_MINUTE %v", err)
	}

	if cfg.ReadTimeout, err = durationEnv(get("OAUTH2_READ_TIMEOUT"), defaultReadTimeout); err != nil {
		fail("OAUTH2_READ_TIMEOUT %v", err)
	}
	if cfg.WriteTimeout, err = durationEnv(get("OAUTH2_WRITE_TIMEOUT"), defaultWriteTimeout); err != nil {
		fail("OAUTH2_WRITE_TIMEOUT %v", err)
	}
	if cfg.IdleTimeout, err = durationEnv(get("OAUTH2_IDLE_TIMEOUT"), defaultIdleTimeout); err != nil {
		fail("OAUTH2_IDLE_TIMEOUT %v", err)
	}
	if cfg.MaxHeaderBytes, err = positiveIntEnv(get("OAUTH2_MAX_HEADER_BYTES"), defaultMaxHeaderBytes); err != nil {
		fail("OAUTH2_MAX_HEADER_BYTES %v", err)
	}

	// Conformance mode is a strict "1": no truthy synonyms enable test-mode
	// credentials by accident.
	switch mode := get("OAUTH2_CONFORMANCE_MODE"); mode {
	case "", "0":
	case "1":
		cfg.ConformanceMode = true
	default:
		fail("OAUTH2_CONFORMANCE_MODE must be 1 or unset (got %q)", mode)
	}

	// Post-login destination: conformance mode only, same-origin absolute path.
	cfg.SocialDefaultReturnTo = get("OAUTH2_SOCIAL_DEFAULT_RETURN_TO")
	if cfg.SocialDefaultReturnTo != "" {
		if !cfg.ConformanceMode {
			fail("OAUTH2_SOCIAL_DEFAULT_RETURN_TO requires OAUTH2_CONFORMANCE_MODE=1")
		} else if err := validateReturnTo(cfg.SocialDefaultReturnTo); err != nil {
			fail("OAUTH2_SOCIAL_DEFAULT_RETURN_TO %v", err)
		}
	}

	// Provider endpoint overrides: conformance mode only, one complete triple
	// per known provider, and loopback http origins only (contract §7.10).
	cfg.ProviderEndpoints, err = validateProviderEndpoints(get, cfg.ConformanceMode)
	if err != nil {
		fail("OAUTH2 provider endpoint overrides %v", err)
	}

	// RFC 9396 types and RFC 9101 policy.
	cfg.AuthorizationDetailsTypes = strings.FieldsFunc(get("OAUTH2_AUTHORIZATION_DETAILS_TYPES"), func(r rune) bool { return r == ',' || r == ' ' })
	if raw := get("OAUTH2_ACR_VALUES_SUPPORTED"); raw != "" {
		seen := make(map[string]bool)
		for _, token := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' }) {
			if seen[token] {
				continue
			}
			seen[token] = true
			cfg.ACRValuesSupported = append(cfg.ACRValuesSupported, token)
		}
		// FieldsFunc collapses delimiters, so detect an empty token explicitly
		// (a trailing comma, or ",,") and fail closed instead of ignoring it.
		if len(cfg.ACRValuesSupported) == 0 || strings.Contains(raw, ",,") ||
			strings.HasPrefix(raw, ",") || strings.HasSuffix(raw, ",") {
			fail("OAUTH2_ACR_VALUES_SUPPORTED must not contain empty tokens")
		}
	}
	if cfg.RequireSignedRequestObject, err = boolEnv(get("OAUTH2_REQUIRE_SIGNED_REQUEST_OBJECT"), false); err != nil {
		fail("OAUTH2_REQUIRE_SIGNED_REQUEST_OBJECT %v", err)
	}

	validateMTLS(&cfg, get, fail)

	// Storage.
	if cfg.DynamicRegistration, err = boolEnv(get("OAUTH2_DYNAMIC_REGISTRATION"), false); err != nil {
		fail("OAUTH2_DYNAMIC_REGISTRATION %v", err)
	}
	if cfg.ConformanceMode {
		cfg.DynamicRegistration = true
	}
	if production && cfg.DynamicRegistration {
		fail("OAUTH2_DYNAMIC_REGISTRATION=true is not allowed in production (open registration has no approved access policy)")
	}
	if cfg.StorageDSN == "" {
		cfg.StorageDSN = MemoryDSN
	}
	if strings.HasPrefix(cfg.StorageDSN, "postgres://") || strings.HasPrefix(cfg.StorageDSN, "postgresql://") {
		cfg.StorageDriver = "postgres"
		if production {
			if err := validatePostgresTLS(cfg.StorageDSN); err != nil {
				fail("OAUTH2_STORAGE_DSN %v", err)
			}
		}
	} else if strings.Contains(cfg.StorageDSN, "://") {
		fail("OAUTH2_STORAGE_DSN has an unsupported database scheme")
	} else {
		cfg.StorageDriver = "sqlite"
	}
	switch {
	case production && cfg.StorageDSN == MemoryDSN:
		fail("OAUTH2_STORAGE_DSN must be a persistent database in production (process-local storage loses state and cannot be shared)")
	case cfg.ConformanceMode && cfg.StorageDSN != MemoryDSN:
		fail("OAUTH2_STORAGE_DSN must be %s in conformance mode (test-mode state must not touch a shared or persistent store)", MemoryDSN)
	}

	if production {
		if !cfg.CookieSecure {
			fail("OAUTH2_COOKIE_SECURE=false is not allowed in production")
		}
		if cfg.AllowInsecureRedirects {
			fail("OAUTH2_ALLOW_INSECURE_REDIRECTS=true is not allowed in production")
		}
		if cfg.ConformanceMode {
			fail("OAUTH2_CONFORMANCE_MODE=1 is not allowed in production")
		}
	}

	switch {
	case cfg.ConformanceMode && cfg.ConformanceSeed == "":
		fail("OAUTH2_CONFORMANCE_SEED is required when OAUTH2_CONFORMANCE_MODE=1")
	case !cfg.ConformanceMode && cfg.ConformanceSeed != "":
		fail("OAUTH2_CONFORMANCE_SEED is set but OAUTH2_CONFORMANCE_MODE is not 1; refusing to ignore it silently")
	}

	if len(problems) > 0 {
		return Config{}, fmt.Errorf("invalid configuration: %s", strings.Join(problems, "; "))
	}
	return cfg, nil
}

// knownSocialProviders mirrors internal/social's provider registry. Config
// cannot import that package (it imports config), so the list is repeated here
// and covered by tests; an unknown prefix is refused, never ignored.
var knownSocialProviders = []string{"google", "github", "microsoft", "azure", "okta", "auth0"}

// validateProviderEndpoints reads OAUTH2_<PROVIDER>_{AUTH,TOKEN,USERINFO}_URL.
// The overrides exist solely for the contract's runner-owned loopback IdP: all
// three must be set together, only to absolute http loopback URLs with a path
// and no query/userinfo/fragment, and only while conformance mode is on.
// Anything else fails closed at config load; production never sees them.
func validateProviderEndpoints(get func(string) string, conformance bool) (ProviderEndpoints, error) {
	out := make(ProviderEndpoints)
	var problems []string
	for _, name := range knownSocialProviders {
		prefix := "OAUTH2_" + strings.ToUpper(name) + "_"
		raw := map[string]string{
			"auth":     get(prefix + "AUTH_URL"),
			"token":    get(prefix + "TOKEN_URL"),
			"userinfo": get(prefix + "USERINFO_URL"),
		}
		set := 0
		for _, v := range raw {
			if v != "" {
				set++
			}
		}
		if set == 0 {
			continue
		}
		if !conformance {
			problems = append(problems, prefix+"*_URL requires OAUTH2_CONFORMANCE_MODE=1")
			continue
		}
		if set != 3 {
			problems = append(problems, prefix+"*_URL must set all three of AUTH_URL, TOKEN_URL and USERINFO_URL together")
			continue
		}
		invalid := false
		for _, suffix := range []string{"AUTH_URL", "TOKEN_URL", "USERINFO_URL"} {
			key := prefix + suffix
			if err := validateLoopbackEndpoint(raw[strings.ToLower(strings.TrimSuffix(suffix, "_URL"))]); err != nil {
				problems = append(problems, key+" "+err.Error())
				invalid = true
			}
		}
		if !invalid {
			out[name] = ProviderEndpointURLs{
				Authorize: raw["auth"], Token: raw["token"], Userinfo: raw["userinfo"],
			}
		}
	}
	return out, errors.Join(toErrors(problems)...)
}

func toErrors(problems []string) []error {
	errs := make([]error, 0, len(problems))
	for _, p := range problems {
		errs = append(errs, errors.New(p))
	}
	return errs
}

// validateReturnTo is the config-load mirror of social.SafeReturnTo's
// same-origin rule. The handler re-applies SafeReturnTo at request time, so
// validation here is a fail-closed guard against a typo in operator config.
func validateReturnTo(raw string) error {
	if raw == "" || raw[0] != '/' {
		return errors.New("must be a same-origin absolute path")
	}
	if len(raw) > 1 && (raw[1] == '/' || raw[1] == '\\') || strings.ContainsRune(raw, '\\') {
		return errors.New("must be a same-origin path")
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "/%2f") || strings.Contains(lower, "/%5c") {
		return errors.New("must be a same-origin path")
	}
	if strings.ContainsAny(raw, "{}") {
		return errors.New("must be a literal path without ServeMux wildcards")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Fragment != "" || u.RawQuery != "" {
		return errors.New("must be a same-origin path with no query or fragment")
	}
	return nil
}

func validateLoopbackEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	if !u.IsAbs() || u.Host == "" || u.Scheme != "http" {
		return errors.New("must be an absolute http URL on a loopback host")
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return errors.New("must use a loopback host (127.0.0.1, localhost or ::1)")
	}
	if u.User != nil || u.Path == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("must be an http loopback URL with a path and no userinfo, query or fragment")
	}
	return nil
}

// validateMTLS reads and validates the OAUTH2_MTLS_* variables. A partial
// configuration is an error, never a silently disabled listener.
func validateMTLS(cfg *Config, get func(string) string, fail func(string, ...any)) {
	cfg.MTLSAddr = get("OAUTH2_MTLS_ADDR")
	cfg.MTLSCert = get("OAUTH2_MTLS_CERT")
	cfg.MTLSKey = get("OAUTH2_MTLS_KEY")
	cfg.MTLSClientCAFile = get("OAUTH2_MTLS_CLIENT_CA_FILE")
	cfg.MTLSBaseURL = get("OAUTH2_MTLS_BASE_URL")

	if cfg.MTLSAddr == "" {
		if cfg.MTLSCert != "" || cfg.MTLSKey != "" || cfg.MTLSClientCAFile != "" || cfg.MTLSBaseURL != "" {
			fail("OAUTH2_MTLS_* is set but OAUTH2_MTLS_ADDR is not; refusing to ignore it silently")
		}
		return
	}
	if cfg.MTLSAddr == cfg.Addr {
		fail("OAUTH2_MTLS_ADDR must differ from OAUTH2_ADDR")
	}
	conformanceCA := get("OAUTH2_CONFORMANCE_MODE") == "1"

	switch {
	case cfg.MTLSCert == "":
		fail("OAUTH2_MTLS_CERT is required when OAUTH2_MTLS_ADDR is set")
	case cfg.MTLSKey == "":
		fail("OAUTH2_MTLS_KEY is required when OAUTH2_MTLS_ADDR is set")
	default:
		if err := validateKeyPair(cfg.MTLSCert, cfg.MTLSKey); err != nil {
			fail("OAUTH2_MTLS_CERT/OAUTH2_MTLS_KEY %v", err)
		}
	}
	switch {
	case cfg.MTLSClientCAFile == "" && !conformanceCA:
		fail("OAUTH2_MTLS_CLIENT_CA_FILE is required when OAUTH2_MTLS_ADDR is set")
	case cfg.MTLSClientCAFile != "":
		if err := validateCAFile(cfg.MTLSClientCAFile); err != nil {
			fail("OAUTH2_MTLS_CLIENT_CA_FILE %v", err)
		}
	}
	if err := validateMTLSBaseURL(cfg.MTLSBaseURL); err != nil {
		fail("OAUTH2_MTLS_BASE_URL %v", err)
	}
}

// validateKeyPair requires readable regular files that form a usable TLS key
// pair, with a private key not accessible by group or other. Errors never echo
// file contents.
func validateKeyPair(certFile, keyFile string) error {
	for _, f := range []string{certFile, keyFile} {
		info, err := os.Stat(f)
		if err != nil {
			return errors.New("must name readable files")
		}
		if !info.Mode().IsRegular() {
			return errors.New("must name regular files")
		}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(keyFile); err == nil && info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("private key must not be accessible by group or other (mode is %#o, want 0600 or stricter)", info.Mode().Perm())
		}
	}
	if _, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil {
		return errors.New("do not form a valid certificate and key pair")
	}
	return nil
}

func validateCAFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return errors.New("is not readable")
	}
	if !info.Mode().IsRegular() {
		return errors.New("must be a regular file")
	}
	data, err := os.ReadFile(path) // #nosec G304 -- gosec: operator-configured CA path
	if err != nil {
		return errors.New("is not readable")
	}
	if strings.Contains(string(data), "PRIVATE KEY") {
		return errors.New("must hold public CA certificates only (found private key material)")
	}
	if _, err := mtls.ParseCAPool(data); err != nil {
		return errors.New("must contain at least one PEM CA certificate")
	}
	return nil
}

func validateMTLSBaseURL(raw string) error {
	if raw == "" {
		return errors.New("is required when OAUTH2_MTLS_ADDR is set")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	if u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return errors.New("must be an absolute https URL with a host")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("must be an origin only (no userinfo, path, query or fragment)")
	}
	return nil
}

func validateIssuer(raw string, production bool) error {
	if raw == "" {
		return errors.New("is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("is not a valid URL: %w", err)
	}
	if !u.IsAbs() || u.Host == "" || u.Hostname() == "" {
		return errors.New("must be an absolute URL with a host")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("scheme must be https or http (got %q)", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("must not contain userinfo, query or fragment (RFC 8414 §2)")
	}
	if production && u.Scheme != "https" {
		return errors.New("must use https in production")
	}
	return nil
}

func validateKeyFile(path string) error {
	if path == "" {
		return errors.New("is required (signing keys are persisted, never generated per start)")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("is not readable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("must be a regular file")
	}
	if info.Size() == 0 {
		return errors.New("is empty")
	}
	// POSIX permission bits are only meaningful off Windows.
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return fmt.Errorf("must not be accessible by group or other (mode is %#o, want 0600 or stricter)", perm)
		}
	}
	return nil
}

// intEnv parses an optional integer, returning fallback when raw is empty.
func intEnv(raw string, fallback int) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("must be an integer (got %q)", raw)
	}
	return v, nil
}

// validatePostgresTLS requires an explicit sslmode that encrypts the
// connection. It never echoes the DSN: the error names the parameter only.
func validatePostgresTLS(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	switch mode := u.Query().Get("sslmode"); mode {
	case "require", "verify-ca", "verify-full":
		return nil
	case "":
		return errors.New("must set sslmode to require, verify-ca or verify-full in production (sslmode is missing)")
	default:
		return errors.New("must set sslmode to require, verify-ca or verify-full in production (the configured sslmode does not guarantee an encrypted connection)")
	}
}

func durationEnv(raw string, fallback time.Duration) (time.Duration, error) {
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("must be a positive duration such as 30s (got %q)", raw)
	}
	return d, nil
}

func positiveIntEnv(raw string, fallback int) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("must be a positive integer (got %q)", raw)
	}
	return n, nil
}

func boolEnv(raw string, fallback bool) (bool, error) {
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("must be true or false (got %q)", raw)
	}
	return v, nil
}
