package jwt

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func parsePKCS1(b []byte) (*rsa.PrivateKey, error) {
	return x509.ParsePKCS1PrivateKey(b)
}

func parsePKCS8(b []byte) (any, error) {
	return x509.ParsePKCS8PrivateKey(b)
}

// marshalRSAPublicKeyDER returns the PKCS#1 RSAPublicKey DER encoding.
// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
func marshalRSAPublicKeyDER(pub *rsa.PublicKey) []byte {
	// Use x509.MarshalPKIXPublicKey then extract? Simpler: build PKCS#1 by
	// hand with asn1.
	der, err := asn1.Marshal(rsaPublicKey{N: pub.N, E: pub.E})
	if err != nil {
		// Unreachable for a well-formed *rsa.PublicKey.
		panic(err)
	}
	return der
}

type rsaPublicKey struct {
	N *big.Int
	E int
}

func mustJSON(v map[string]any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func parseJSON(b []byte) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// marshalRSAPrivateKeyPEM returns a PKCS#8 PEM encoding of key, for tests.
func marshalRSAPrivateKeyPEM(t requireTB, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// activeKey returns the active private key and kid under a read lock.
func (ks *KeySet) activeKey() (*rsa.PrivateKey, string) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.key, ks.kid
}

// liveRetiredLocked returns retired keys still in their grace window.
// Caller holds at least ks.mu.RLock().
func (ks *KeySet) liveRetiredLocked(now time.Time) []retiredKey {
	live := make([]retiredKey, 0, len(ks.retired))
	for _, r := range ks.retired {
		if r.retireAt != nil && now.Before(*r.retireAt) {
			live = append(live, r)
		}
	}
	return live
}

// jwksLocked builds the published set from the active key plus live retired
// keys. Caller holds at least ks.mu.RLock().
func (ks *KeySet) jwksLocked(now time.Time) jose.JSONWebKeySet {
	keys := make([]jose.JSONWebKey, 0, 1+len(ks.retired))
	keys = append(keys, jose.JSONWebKey{
		Key:       &ks.key.PublicKey,
		KeyID:     ks.kid,
		Algorithm: string(jose.RS256),
		Use:       "sig",
	})
	for _, r := range ks.liveRetiredLocked(now) {
		keys = append(keys, jose.JSONWebKey{
			Key:       r.key,
			KeyID:     r.kid,
			Algorithm: string(jose.RS256),
			Use:       "sig",
		})
	}
	return jose.JSONWebKeySet{Keys: keys}
}

type requireTB interface {
	Helper()
	Fatalf(string, ...any)
}
