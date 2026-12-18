package jwt

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// MaxRotationGrace is the largest accepted retirement grace period.
const MaxRotationGrace = 365 * 24 * time.Hour

// RotateResult reports the outcome of a rotation. RetireAt is nil when the
// previous key was revoked immediately (grace == 0).
type RotateResult struct {
	NewKID      string     `json:"new_kid"`
	PreviousKID string     `json:"previous_kid"`
	RetireAt    *time.Time `json:"retire_at"`
}

const (
	keyringVersion = 1
	algRS256       = "RS256"
)

type keyringDoc struct {
	Version int `json:"version"`
	Active  struct {
		Kid        string `json:"kid"`
		Alg        string `json:"alg"`
		PrivatePEM string `json:"private_pem"`
		CreatedAt  string `json:"created_at"`
	} `json:"active"`
	Retired []keyringRetired `json:"retired"`
}

type keyringRetired struct {
	Kid       string `json:"kid"`
	Alg       string `json:"alg"`
	PublicPEM string `json:"public_pem"`
	RetireAt  string `json:"retire_at"`
}

// looksLikeKeyring reports whether raw starts with a JSON object. PEM files and
// the placeholder sentinel take the legacy path.
func looksLikeKeyring(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

// loadKeyring strictly decodes a v1 keyring and builds a KeySet. Any schema,
// PEM, kid, or modulus problem fails closed in every environment.
func loadKeyring(raw []byte, path string, opts ...KeySetOption) (*KeySet, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc keyringDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("jwt: decode keyring: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("jwt: keyring has trailing data")
	}
	if doc.Version != keyringVersion {
		return nil, fmt.Errorf("jwt: keyring version %d, want %d", doc.Version, keyringVersion)
	}
	if doc.Retired == nil {
		return nil, errors.New("jwt: keyring retired must be an explicit array")
	}
	if doc.Active.Alg != algRS256 || doc.Active.Kid == "" {
		return nil, errors.New("jwt: keyring has invalid active key")
	}
	created, err := parseTimestamp(doc.Active.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("jwt: active created_at: %w", err)
	}
	key, err := parseRSAPrivateKey([]byte(doc.Active.PrivatePEM))
	if err != nil {
		return nil, fmt.Errorf("jwt: active private_pem: %w", err)
	}
	if keyID(&key.PublicKey) != doc.Active.Kid {
		return nil, errors.New("jwt: active kid does not match private_pem")
	}
	ks, err := newKeySet(key, path, true, opts...)
	if err != nil {
		return nil, err
	}
	ks.created = created
	seen := map[string]bool{doc.Active.Kid: true}
	now := ks.now()
	for _, entry := range doc.Retired {
		if entry.Alg != algRS256 || entry.Kid == "" || seen[entry.Kid] {
			return nil, errors.New("jwt: keyring has invalid or duplicate retired kid")
		}
		pub, err := parseRSAPublicKey([]byte(entry.PublicPEM))
		if err != nil {
			return nil, fmt.Errorf("jwt: retired public_pem: %w", err)
		}
		if keyID(pub) != entry.Kid {
			return nil, errors.New("jwt: retired kid does not match public_pem")
		}
		at, err := parseTimestamp(entry.RetireAt)
		if err != nil {
			return nil, fmt.Errorf("jwt: retired retire_at: %w", err)
		}
		seen[entry.Kid] = true
		if !now.Before(at) {
			continue // expired entries are dropped on load
		}
		ks.retired = append(ks.retired, retiredKey{
			key: pub, kid: entry.Kid, retireAt: &at, created: created,
		})
	}
	return ks, nil
}

func parseTimestamp(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	if t.Location() != time.UTC && !strings.HasSuffix(s, "Z") {
		return time.Time{}, errors.New("timestamp is not UTC")
	}
	return t.UTC(), nil
}

func parseRSAPublicKey(raw []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	switch block.Type {
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		pub, ok := k.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("not an RSA public key")
		}
		return pub, nil
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	default:
		return nil, fmt.Errorf("unsupported public PEM type %q", block.Type)
	}
}

// RotateWithResult generates a fresh 3072-bit key and retires the previous
// active key for grace (or revokes it immediately when grace == 0).
func (ks *KeySet) RotateWithResult(alg string, grace time.Duration) (RotateResult, error) {
	if alg != algRS256 {
		return RotateResult{}, fmt.Errorf("jwt: unsupported rotation algorithm %q", alg)
	}
	if grace < 0 || grace > MaxRotationGrace {
		return RotateResult{}, fmt.Errorf("jwt: grace %v out of bounds [0, %v]", grace, MaxRotationGrace)
	}
	// Generate outside the write lock: key generation is slow.
	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return RotateResult{}, fmt.Errorf("jwt: generate rotated signing key: %w", err)
	}
	newKID := keyID(&key.PublicKey)

	ks.mu.Lock()
	now := ks.now().UTC()
	prevKey, prevKID := ks.key, ks.kid
	oldRetired := ks.retired
	kept := make([]retiredKey, 0, len(ks.retired)+1)
	for _, r := range ks.retired {
		if r.retireAt != nil && now.Before(*r.retireAt) {
			kept = append(kept, r)
		}
	}
	var retireAt *time.Time
	if grace > 0 {
		at := now.Add(grace)
		retireAt = &at
		kept = append(kept, retiredKey{
			key: &prevKey.PublicKey, kid: prevKID, retireAt: retireAt, created: now,
		})
	}
	ks.key, ks.kid, ks.retired = key, newKID, kept

	result := RotateResult{NewKID: newKID, PreviousKID: prevKID, RetireAt: retireAt}
	if ks.file && ks.path != "" {
		if err := ks.saveLocked(now); err != nil {
			// Roll back in-memory state so disk and memory stay consistent.
			ks.key, ks.kid, ks.retired = prevKey, prevKID, oldRetired
			ks.mu.Unlock()
			return RotateResult{}, err
		}
	}
	ks.mu.Unlock()
	return result, nil
}

// Rotate delegates to RotateWithResult.
func (ks *KeySet) Rotate(alg string, grace time.Duration) (newKID, prevKID string, err error) {
	res, err := ks.RotateWithResult(alg, grace)
	return res.NewKID, res.PreviousKID, err
}

// saveLocked writes the v1 keyring atomically. Caller holds ks.mu.Lock().
func (ks *KeySet) saveLocked(now time.Time) error {
	der, err := x509.MarshalPKCS8PrivateKey(ks.key)
	if err != nil {
		return fmt.Errorf("jwt: marshal private key: %w", err)
	}
	doc := keyringDoc{Version: keyringVersion}
	doc.Active.Kid = ks.kid
	doc.Active.Alg = algRS256
	doc.Active.PrivatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	doc.Active.CreatedAt = ks.created.UTC().Format(time.RFC3339)
	doc.Retired = make([]keyringRetired, 0, len(ks.retired))
	for _, r := range ks.retired {
		if r.retireAt == nil || !now.Before(*r.retireAt) {
			continue
		}
		spki, err := x509.MarshalPKIXPublicKey(r.key)
		if err != nil {
			return fmt.Errorf("jwt: marshal retired public key: %w", err)
		}
		doc.Retired = append(doc.Retired, keyringRetired{
			Kid:       r.kid,
			Alg:       algRS256,
			PublicPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
			RetireAt:  r.retireAt.UTC().Format(time.RFC3339),
		})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("jwt: marshal keyring: %w", err)
	}
	return atomicWrite(ks.path, raw)
}

// atomicWrite writes raw to path via a same-directory temp file, fsync, and
// rename, with mode 0600.
func atomicWrite(path string, raw []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".keyring-*")
	if err != nil {
		return fmt.Errorf("jwt: create temp keyring: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // #nosec G104 -- cleanup is best effort after rename.
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("jwt: chmod temp keyring: %w", err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("jwt: write temp keyring: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("jwt: fsync temp keyring: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("jwt: close temp keyring: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("jwt: rename keyring: %w", err)
	}
	return nil
}

// RotateKeyFile rotates the signing key stored at path, checking file security
// before reading or mutating anything. Symlinks and non-regular files are
// strictly refused (unlike the startup os.Stat check in internal/config).
func RotateKeyFile(path, alg string, grace time.Duration, opts ...KeySetOption) (RotateResult, error) {
	if alg != algRS256 {
		return RotateResult{}, fmt.Errorf("jwt: unsupported rotation algorithm %q", alg)
	}
	if grace < 0 || grace > MaxRotationGrace {
		return RotateResult{}, fmt.Errorf("jwt: grace %v out of bounds [0, %v]", grace, MaxRotationGrace)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return RotateResult{}, fmt.Errorf("jwt: lstat signing key: %w", err)
	}
	if !info.Mode().IsRegular() {
		return RotateResult{}, fmt.Errorf("jwt: signing key is not a regular file: %s", path)
	}
	if info.Size() == 0 {
		return RotateResult{}, errors.New("jwt: signing key file is empty")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return RotateResult{}, fmt.Errorf("jwt: signing key file is group/other accessible: %s", path)
	}
	// #nosec G304 -- operator-controlled configuration path.
	raw, err := os.ReadFile(path)
	if err != nil {
		return RotateResult{}, fmt.Errorf("jwt: read signing key: %w", err)
	}
	if isPlaceholder(raw) {
		return RotateResult{}, errors.New("jwt: refusing to rotate placeholder signing key")
	}
	ks, err := PrepareKeySet(path, true, opts...)
	if err != nil {
		return RotateResult{}, err
	}
	return ks.RotateWithResult(alg, grace)
}
