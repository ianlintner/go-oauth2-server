// Package jwt implements JWT signing, verification and JWKS publication for
// the token-lifecycle stage: an RS256 signer/verifier (oauth.Signer/Verifier)
// backed by go-jose, with persisted keys and a stable key id (kid).
//
// Key provision rule (see docs/architecture-proposal.md): signing keys are
// persisted and rotated deliberately, never regenerated per restart. In
// production the key file must contain a real RSA key. In development/test the
// file may contain placeholder material, in which case an ephemeral RSA key is
// generated for the process lifetime so the contract runner (which writes
// "placeholder-key-material") still gets a working JWKS. Production refuses to
// invent a key.
package jwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// rsaBits is the RSA modulus size for generated/ephemeral keys.
	rsaBits = 3072
	// minRSABits is the smallest accepted modulus for a signing key
	// (RFC 7518 section 3.3, RFC 8725 section 3.5).
	minRSABits = 2048
)

// Clock reports the current time; tests inject a deterministic clock.
type Clock interface{ Now() time.Time }

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// KeySetOption customizes a KeySet.
type KeySetOption func(*KeySet)

// WithClock sets the clock used for rotation grace decisions. A nil clock
// leaves the system clock in place.
func WithClock(c Clock) KeySetOption {
	return func(ks *KeySet) {
		if c != nil {
			ks.clock = c
		}
	}
}

// retiredKey is a previously active signing key retained for verification
// until retireAt. A nil retireAt means no grace was granted at rotation time
// and the key is never served again.
type retiredKey struct {
	key      *rsa.PublicKey
	kid      string
	retireAt *time.Time
	created  time.Time
}

// KeySet holds the active RSA signing key and public keys retained in grace.
// All accessors are safe for concurrent use with Rotate.
type KeySet struct {
	mu      sync.RWMutex
	key     *rsa.PrivateKey
	kid     string
	clock   Clock
	path    string
	file    bool // backed by a real key file (not placeholder material)
	created time.Time
	retired []retiredKey
}

func (ks *KeySet) now() time.Time { return ks.clock.Now() }

// PrepareKeySet loads a signing key from path, applying the provision rule
// described above. production must be true for the production environment.
func PrepareKeySet(path string, production bool, opts ...KeySetOption) (*KeySet, error) {
	// #nosec G304 -- the key file path is operator configuration, not request input.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("jwt: read signing key: %w", err)
	}

	if looksLikeKeyring(raw) {
		ks, loadErr := loadKeyring(raw, path, opts...)
		if loadErr != nil {
			return nil, loadErr
		}
		return ks, nil
	}

	if key, loadErr := parseRSAPrivateKey(raw); loadErr == nil {
		return NewKeySetWithPath(key, path, opts...)
	} else if !isPlaceholder(raw) || production {
		// Not a parseable RSA key and not the placeholder sentinel. Either we
		// are in production (never invent a key), or the file is meant to hold
		// a real key but is mangled/wrong — fail loudly so a truncated or
		// mistyped key is never silently replaced with an ephemeral one whose
		// JWKS diverges from the published keys on the next restart.
		return nil, loadErr
	}

	// Only the literal placeholder sentinel in a non-production environment
	// falls through to an ephemeral generated key: the contract smoke/conformance
	// scripts write "placeholder-key-material" precisely because it is not a
	// key, and the runner still needs a working JWKS.
	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return nil, fmt.Errorf("jwt: generate ephemeral signing key: %w", err)
	}
	return NewKeySet(key, opts...)
}

// isPlaceholder reports whether raw is the sentinel placeholder the conformance
// runner writes in place of a real signing key.
func isPlaceholder(raw []byte) bool {
	return strings.TrimSpace(string(raw)) == "placeholder-key-material"
}

// NewKeySet builds a KeySet from an existing RSA private key. It refuses a
// nil key and a modulus smaller than 2048 bits.
func NewKeySet(key *rsa.PrivateKey, opts ...KeySetOption) (*KeySet, error) {
	return newKeySet(key, "", false, opts...)
}

// NewKeySetWithPath builds a file-backed KeySet: rotations persist to path.
func NewKeySetWithPath(key *rsa.PrivateKey, path string, opts ...KeySetOption) (*KeySet, error) {
	return newKeySet(key, path, true, opts...)
}

func newKeySet(key *rsa.PrivateKey, path string, file bool, opts ...KeySetOption) (*KeySet, error) {
	if key == nil {
		return nil, errors.New("jwt: signing key is nil")
	}
	if bits := key.N.BitLen(); bits < minRSABits {
		return nil, fmt.Errorf("jwt: signing key modulus is %d bits, want at least %d", bits, minRSABits)
	}
	ks := &KeySet{
		key:     key,
		kid:     keyID(&key.PublicKey),
		clock:   systemClock{},
		path:    path,
		file:    file,
		created: time.Now().UTC(),
		retired: []retiredKey{},
	}
	for _, o := range opts {
		o(ks)
	}
	return ks, nil
}

// parseRSAPrivateKey parses a PEM PKCS#1 or PKCS#8 RSA private key.
func parseRSAPrivateKey(raw []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return parsePKCS1(block.Bytes)
	case "PRIVATE KEY":
		k, err := parsePKCS8(block.Bytes)
		if err != nil {
			return nil, err
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("not an RSA key")
		}
		return rk, nil
	default:
		return nil, fmt.Errorf("unsupported PEM type %q", block.Type)
	}
}

// keyID is the stable kid: base64(rawurl) of the SHA-256 of the DER public key.
func keyID(pub *rsa.PublicKey) string {
	sum := sha256.Sum256(x509PublicKeyDER(pub))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func x509PublicKeyDER(pub *rsa.PublicKey) []byte {
	// PKCS#1 DER: SEQUENCE { INTEGER n, INTEGER e }. Reconstruct the minimal
	// DER without pulling in the full x509 marshal path (which varies by Go
	// version). RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
	return marshalRSAPublicKeyDER(pub)
}

// Signer signs claim sets into RS256 JWTs with the active key.
type Signer struct {
	ks  *KeySet
	typ string
}

// SignerOption customizes a Signer.
type SignerOption func(*Signer)

// WithType sets the JWT typ header (RFC 9068 uses "at+jwt").
func WithType(typ string) SignerOption { return func(s *Signer) { s.typ = typ } }

// NewSigner returns an oauth.Signer for ks.
func NewSigner(ks *KeySet, opts ...SignerOption) *Signer {
	s := &Signer{ks: ks, typ: "JWT"}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Kid returns the active key id of the signer's key set.
func (s *Signer) Kid() string { return s.ks.Kid() }

// Sign implements oauth.Signer. Header and payload kid are snapped from the
// same read lock so a concurrent Rotate cannot split them.
func (s *Signer) Sign(_ context.Context, claims map[string]any) (string, error) {
	s.ks.mu.RLock()
	key, kid := s.ks.key, s.ks.kid
	payload := claims
	if _, ok := claims["kid"]; ok {
		payload = make(map[string]any, len(claims))
		for k, v := range claims {
			payload[k] = v
		}
		payload["kid"] = kid
	}
	s.ks.mu.RUnlock()

	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(s.typ)).WithHeader("kid", kid),
	)
	if err != nil {
		return "", fmt.Errorf("jwt: new signer: %w", err)
	}
	raw, err := signer.Sign([]byte(mustJSON(payload)))
	if err != nil {
		return "", fmt.Errorf("jwt: sign: %w", err)
	}
	return raw.CompactSerialize()
}

// Verifier validates RS256 JWTs against the key set and returns their claims.
type Verifier struct {
	ks  *KeySet
	typ string // required JOSE typ header when non-empty
}

// VerifierOption customizes a Verifier.
type VerifierOption func(*Verifier)

// WithRequiredType requires the JOSE typ header to equal typ (RFC 9068 uses
// "at+jwt"). A token with a different or missing typ fails verification.
func WithRequiredType(typ string) VerifierOption {
	return func(v *Verifier) { v.typ = typ }
}

// NewVerifier returns an oauth.Verifier for ks.
func NewVerifier(ks *KeySet, opts ...VerifierOption) *Verifier {
	v := &Verifier{ks: ks}
	for _, o := range opts {
		o(v)
	}
	return v
}

// Verify implements oauth.Verifier.
func (v *Verifier) Verify(_ context.Context, token string) (map[string]any, error) {
	obj, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return nil, fmt.Errorf("jwt: parse: %w", err)
	}
	// Select the key by kid header when present; otherwise try every live key.
	hdr := obj.Signatures[0].Header
	if v.typ != "" {
		var typ string
		switch t := hdr.ExtraHeaders[jose.HeaderType].(type) {
		case jose.ContentType:
			typ = string(t)
		case string:
			typ = t
		}
		if typ != v.typ {
			return nil, fmt.Errorf("jwt: unexpected typ %q, want %q", typ, v.typ)
		}
	}

	v.ks.mu.RLock()
	now := v.ks.now()
	activeKey, activeKID := &v.ks.key.PublicKey, v.ks.kid
	retired := v.ks.liveRetiredLocked(now)
	v.ks.mu.RUnlock()

	candidates := []*rsa.PublicKey{activeKey}
	candidateKIDs := []string{activeKID}
	for _, r := range retired {
		candidates = append(candidates, r.key)
		candidateKIDs = append(candidateKIDs, r.kid)
	}
	indexes := []int{0}
	if hdr.KeyID != "" {
		indexes = nil
		for i, kid := range candidateKIDs {
			if kid == hdr.KeyID {
				indexes = append(indexes, i)
				break
			}
		}
		if len(indexes) == 0 {
			return nil, errors.New("jwt: unknown kid")
		}
	}
	for _, i := range indexes {
		payload, err := obj.Verify(candidates[i])
		if err == nil {
			claims, err := parseJSON(payload)
			if err != nil {
				return nil, fmt.Errorf("jwt: claims: %w", err)
			}
			return claims, nil
		}
	}
	return nil, errors.New("jwt: verify: signature does not match any live key")
}

// JWKS returns the published JSON Web Key Set (RFC 7517).
func (ks *KeySet) JWKS() jose.JSONWebKeySet {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.jwksLocked(ks.now())
}

// Kid returns the active key id.
func (ks *KeySet) Kid() string {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.kid
}

// KeyID returns the active key id. It exists alongside Kid so a KeySet can
// satisfy interfaces that name the accessor KeyID.
func (ks *KeySet) KeyID() string { return ks.Kid() }

// HasKeyID reports whether kid is active or still within its grace window.
func (ks *KeySet) HasKeyID(kid string) bool {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	if kid == ks.kid {
		return true
	}
	for _, r := range ks.liveRetiredLocked(ks.now()) {
		if r.kid == kid {
			return true
		}
	}
	return false
}

// PublicJWKS returns the published JSON Web Key Set as raw JSON, for the
// discovery endpoint (RFC 8414) via the token-lifecycle service.
func (ks *KeySet) PublicJWKS() (json.RawMessage, error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return json.Marshal(ks.jwksLocked(ks.now()))
}
