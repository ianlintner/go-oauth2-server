// Package jwtassert verifies JOSE assertions used by RFC 7523 (JWT-bearer
// grant and private_key_jwt client authentication). It mirrors the reference
// implementation at rust-oauth2-server@2482758d: only public verification
// keys, a bounded JWKS cache, and an SSRF-resistant HTTPS fetcher.
package jwtassert

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

const (
	maxJWKSBytes    = 1 << 20
	defaultTTL      = 300 * time.Second
	minTTL          = 30 * time.Second
	maxTTL          = 24 * time.Hour
	fetchTimeout    = 5 * time.Second
	privateMemberRD = "a private JWK member is not allowed for verification"
)

// Result is the verified assertion: its payload claims and the header whose
// kid selected the key.
type Result struct {
	Claims map[string]any
	Header jose.Header
}

// Source supplies verification keys for an assertion.
type Source interface {
	Keys(ctx context.Context) (jose.JSONWebKeySet, error)
}

// StaticSource uses a registered inline JWK set; no network is involved.
type StaticSource string

func (s StaticSource) Keys(context.Context) (jose.JSONWebKeySet, error) {
	set, err := ValidateJWKS(string(s))
	if err != nil {
		return jose.JSONWebKeySet{}, oauth.InvalidClient("Client inline JWKS is not valid JSON", false)
	}
	return set, nil
}

// ValidateJWKS parses a JWK set and rejects any private/symmetric key material.
// Rejecting private members at registration prevents accidental disclosure and
// prevents an attacker from choosing the verification key through `jwk` headers.
func ValidateJWKS(raw string) (jose.JSONWebKeySet, error) {
	var probe struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(raw), &probe); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	if len(probe.Keys) == 0 {
		return jose.JSONWebKeySet{}, fmt.Errorf("JWKS has no keys")
	}
	for _, key := range probe.Keys {
		for _, field := range []string{"d", "p", "q", "dp", "dq", "qi", "k", "oth"} {
			if _, ok := key[field]; ok {
				return jose.JSONWebKeySet{}, fmt.Errorf("%s", privateMemberRD)
			}
		}
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal([]byte(raw), &set); err != nil {
		return jose.JSONWebKeySet{}, err
	}
	for _, key := range set.Keys {
		if !key.IsPublic() {
			return jose.JSONWebKeySet{}, fmt.Errorf("%s", privateMemberRD)
		}
	}
	return set, nil
}

// Verify checks the JWS signature and the RFC 7523 §2 required claims. The
// caller applies audience, issuer and subject policy after this call.
func Verify(ctx context.Context, token string, source Source, algs []jose.SignatureAlgorithm, now time.Time) (Result, error) {
	res, err := VerifySignature(ctx, token, source, algs, "JWT")
	if err != nil {
		return Result{}, err
	}
	return validateClaims(res, now)
}

// validateClaims applies the RFC 7523 §2 required-claim and time policy to an
// already signature-verified assertion. Both the JWKS and HMAC paths share it
// so a client cannot get a weaker time check by choosing a different method.
func validateClaims(res Result, now time.Time) (Result, error) {
	claims := res.Claims
	for _, name := range []string{"iss", "sub", "aud", "exp", "iat", "jti"} {
		if claims[name] == nil {
			return Result{}, oauth.InvalidGrant(fmt.Sprintf("assertion validation failed: missing %s", name))
		}
	}
	if exp, ok := number(claims["exp"]); !ok || !now.Before(time.Unix(exp, 0)) {
		return Result{}, oauth.InvalidGrant("assertion validation failed: expired")
	}
	if iat, ok := number(claims["iat"]); !ok || time.Unix(iat, 0).After(now.Add(time.Minute)) {
		return Result{}, oauth.InvalidGrant("assertion validation failed: iat is in the future")
	}
	if nbf, ok := number(claims["nbf"]); ok && time.Unix(nbf, 0).After(now.Add(time.Minute)) {
		return Result{}, oauth.InvalidGrant("assertion validation failed: nbf is in the future")
	}
	return res, nil
}

// VerifySignature checks a compact JWS against source and returns its JSON
// claims without applying any claim policy. A typ header, when present, must
// be one of typs (compared case-insensitively). Errors are invalid_grant
// unless the key source itself failed; callers remap as their RFC requires.
func VerifySignature(ctx context.Context, token string, source Source, algs []jose.SignatureAlgorithm, typs ...string) (Result, error) {
	jws, err := jose.ParseSignedCompact(token, algs)
	if err != nil {
		return Result{}, oauth.InvalidGrant("assertion validation failed: malformed JWS")
	}
	if len(jws.Signatures) != 1 {
		return Result{}, oauth.InvalidGrant("assertion must have exactly one signature")
	}
	header := jws.Signatures[0].Header
	if header.ExtraHeaders["typ"] != nil {
		typ, ok := header.ExtraHeaders["typ"].(string)
		if !ok || !slices.ContainsFunc(typs, func(t string) bool { return strings.EqualFold(t, typ) }) {
			return Result{}, oauth.InvalidGrant("assertion validation failed: unexpected typ")
		}
	}
	set, oe := source.Keys(ctx)
	if oe != nil {
		return Result{}, oe
	}
	key, ok := selectKey(set, header)
	if !ok {
		return Result{}, oauth.InvalidGrant("no usable key for the assertion")
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return Result{}, oauth.InvalidGrant("assertion validation failed: bad signature")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Result{}, oauth.InvalidGrant("assertion validation failed: invalid claims")
	}
	return Result{Claims: claims, Header: header}, nil
}

func number(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func selectKey(set jose.JSONWebKeySet, header jose.Header) (*jose.JSONWebKey, bool) {
	var fallback *jose.JSONWebKey
	for i := range set.Keys {
		key := &set.Keys[i]
		if !key.IsPublic() {
			continue
		}
		if header.KeyID != "" {
			if key.KeyID == header.KeyID {
				return key, true
			}
			continue
		}
		if key.Algorithm != "" && key.Algorithm != header.Algorithm {
			continue
		}
		if fallback == nil {
			fallback = key
		}
	}
	return fallback, fallback != nil
}

// StringClaim returns a required string claim.
func StringClaim(claims map[string]any, name string) (string, bool) {
	v, ok := claims[name].(string)
	return v, ok && v != ""
}

// AudienceClaim accepts a single string or an array of strings.
func AudienceClaim(claims map[string]any) []string {
	switch v := claims["aud"].(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// ipLookup is injectable so tests can exercise the SSRF guard with a fixed
// DNS answer instead of depending on the host resolver.
type ipLookup func(context.Context, string) ([]net.IPAddr, error)

// Cache is a bounded, TTL-based JWKS cache. One instance should be shared by
// all handlers of a server.
type Cache struct {
	client        *http.Client
	allowLoopback bool // test-only escape hatch, mirrors jwks_cache.rs
	lookupIP      ipLookup
	mu            sync.Mutex
	entries       map[string]cacheEntry
}

type cacheEntry struct {
	set       jose.JSONWebKeySet
	expiresAt time.Time
}

func NewCache(base *http.Client, allowLoopbackForTests bool) *Cache {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if base != nil && base.Transport != nil {
		if t, ok := base.Transport.(*http.Transport); ok {
			transport = t.Clone()
		}
		if base.Jar != nil {
			// test servers supply their own root CA through the transport
		}
	}
	c := &Cache{
		client:        &http.Client{Transport: transport, Timeout: fetchTimeout},
		allowLoopback: allowLoopbackForTests,
		lookupIP:      net.DefaultResolver.LookupIPAddr,
		entries:       make(map[string]cacheEntry),
	}
	transport.DialContext = c.dialContext()
	return c
}

// Seed installs a validated key set under uri without a network fetch. It is
// used by operators that manage issuer keys out of band and by tests that
// exercise the token endpoint against a deterministic key set.
func (c *Cache) Seed(uri string, raw string) error {
	set, err := ValidateJWKS(raw)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.entries[uri] = cacheEntry{set: set, expiresAt: time.Now().Add(maxTTL)}
	c.mu.Unlock()
	return nil
}

func (c *Cache) dialContext() func(context.Context, string, string) (net.Conn, error) {
	var d net.Dialer
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := c.lookupIP(ctx, strings.TrimSuffix(host, "."))
		if err != nil {
			return nil, fmt.Errorf("JWKS host resolution failed")
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("JWKS host has no addresses")
		}
		// Every resolved address must be public: a name that answers with both
		// a public and a private address must not be used to reach internal
		// services, and dialling a pinned address prevents a DNS rebinding
		// race between validation and connection setup.
		for _, ip := range ips {
			if !c.ipAllowed(ip.IP) {
				return nil, fmt.Errorf("JWKS host resolves to a non-public address")
			}
		}
		return d.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
}

func (c *Cache) ipAllowed(ip net.IP) bool {
	if c.allowLoopback && ip.IsLoopback() {
		return true
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}

// Fetch returns a freshly validated JWKS, using cached entries until their
// Cache-Control max-age (clamped to the reference's 30s..24h window) elapses.
func (c *Cache) Fetch(ctx context.Context, uri string) (jose.JSONWebKeySet, error) {
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return jose.JSONWebKeySet{}, oauth.InvalidGrant("could not fetch the trusted issuer's JWKS: invalid URI")
	}
	if strings.TrimSuffix(parsed.Hostname(), ".") == "" {
		return jose.JSONWebKeySet{}, oauth.InvalidGrant("could not fetch the trusted issuer's JWKS: invalid URI")
	}
	now := time.Now()
	c.mu.Lock()
	if entry, ok := c.entries[uri]; ok && now.Before(entry.expiresAt) {
		c.mu.Unlock()
		return entry.set, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return jose.JSONWebKeySet{}, oauth.InvalidGrant("could not fetch the trusted issuer's JWKS: invalid URI")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return jose.JSONWebKeySet{}, oauth.InvalidGrant(fmt.Sprintf("could not fetch the trusted issuer's JWKS: %s", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return jose.JSONWebKeySet{}, oauth.InvalidGrant(fmt.Sprintf("could not fetch the trusted issuer's JWKS: HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil || len(body) > maxJWKSBytes {
		return jose.JSONWebKeySet{}, oauth.InvalidGrant("could not fetch the trusted issuer's JWKS: oversized response")
	}
	set, err := ValidateJWKS(string(body))
	if err != nil {
		return jose.JSONWebKeySet{}, oauth.InvalidGrant("could not fetch the trusted issuer's JWKS: invalid JSON")
	}
	ttl := parseMaxAge(resp.Header.Get("Cache-Control"))
	c.mu.Lock()
	c.entries[uri] = cacheEntry{set: set, expiresAt: time.Now().Add(ttl)}
	c.mu.Unlock()
	return set, nil
}

func parseMaxAge(header string) time.Duration {
	ttl := defaultTTL
	for _, directive := range strings.Split(header, ",") {
		directive = strings.TrimSpace(directive)
		if strings.HasPrefix(directive, "max-age=") {
			if seconds, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(directive, "max-age="))); err == nil {
				ttl = time.Duration(seconds) * time.Second
			}
		}
	}
	if ttl < minTTL {
		return minTTL
	}
	if ttl > maxTTL {
		return maxTTL
	}
	return ttl
}
