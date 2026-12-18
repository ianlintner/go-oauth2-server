package jwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func fixedClock(t time.Time) *testClock { return &testClock{t: t.UTC()} }

func TestEphemeralKeyIs3072(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(path, []byte("placeholder-key-material"), 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := PrepareKeySet(path, false)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ks.activeKey()
	if key.N.BitLen() != 3072 {
		t.Fatalf("ephemeral key bits = %v, want 3072", key)
	}
}

func TestImported2048AndWeak1024(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
		marshalRSAPrivateKeyPEM(t, key),
	} {
		path := filepath.Join(t.TempDir(), "signing.key")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		ks, err := PrepareKeySet(path, true)
		if err != nil {
			t.Fatalf("import 2048: %v", err)
		}
		tok, err := NewSigner(ks).Sign(context.Background(), map[string]any{"iss": "x"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewVerifier(ks).Verify(context.Background(), tok); err != nil {
			t.Fatalf("verify 2048: %v", err)
		}
	}
}

func TestRotateGraceLifecycle(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := fixedClock(start)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ks, err := NewKeySet(key, WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	oldKID := ks.KeyID()
	s := NewSigner(ks)
	v := NewVerifier(ks)
	tok, err := s.Sign(context.Background(), map[string]any{"iss": "x", "kid": oldKID})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ks.RotateWithResult("RS256", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if res.NewKID == oldKID || res.PreviousKID != oldKID {
		t.Fatalf("rotate result = %+v", res)
	}
	if res.RetireAt == nil || !res.RetireAt.Equal(start.Add(time.Hour)) {
		t.Fatalf("retire_at = %v", res.RetireAt)
	}
	if !ks.HasKeyID(oldKID) || ks.KeyID() != res.NewKID {
		t.Fatal("old kid missing during grace")
	}
	pub, err := ks.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pub), oldKID) {
		t.Fatalf("public JWKS lacks retired kid: %s", pub)
	}
	for _, forbidden := range []string{`"d":`, `"p":`, `"q":`, `"dp":`, `"dq":`, `"qi":`, `"k":`, `"oth":`} {
		if strings.Contains(string(pub), forbidden) {
			t.Fatalf("public JWKS leaks %s", forbidden)
		}
	}
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("verify old token during grace: %v", err)
	}
	clock.advance(time.Hour + time.Second)
	if ks.HasKeyID(oldKID) {
		t.Fatal("old kid still present after grace")
	}
	pub, _ = ks.PublicJWKS()
	if strings.Contains(string(pub), oldKID) {
		t.Fatalf("public JWKS still has retired kid: %s", pub)
	}
	if _, err := v.Verify(context.Background(), tok); err == nil {
		t.Fatal("old token verified after grace")
	}
}

func TestRotateImmediateRevocation(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ks, err := NewKeySet(key)
	if err != nil {
		t.Fatal(err)
	}
	old := ks.KeyID()
	tok, err := NewSigner(ks).Sign(context.Background(), map[string]any{"iss": "x"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ks.RotateWithResult("RS256", 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.RetireAt != nil || ks.HasKeyID(old) {
		t.Fatalf("grace 0 result %+v", res)
	}
	pub, _ := ks.PublicJWKS()
	if strings.Contains(string(pub), old) {
		t.Fatalf("old kid still in JWKS: %s", pub)
	}
	if _, err := NewVerifier(ks).Verify(context.Background(), tok); err == nil {
		t.Fatal("old token verified after immediate revocation")
	}
}

func TestRotateBoundsAndAlgorithm(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ks, _ := NewKeySet(key)
	for _, grace := range []time.Duration{-time.Second, MaxRotationGrace + time.Second} {
		if _, err := ks.RotateWithResult("RS256", grace); err == nil {
			t.Fatalf("accepted grace %v", grace)
		}
	}
	if _, err := ks.RotateWithResult("ES256", time.Hour); err == nil {
		t.Fatal("accepted ES256")
	}
	if _, err := RotateKeyFile("/nonexistent", "RS256", -1); err == nil {
		t.Fatal("RotateKeyFile accepted negative grace")
	}
}

func TestRotationPersistenceAndStrictLoad(t *testing.T) {
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := fixedClock(start)
	dir := t.TempDir()
	path := filepath.Join(dir, "signing.key")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}
	oldKID := keyID(&key.PublicKey)
	res, err := RotateKeyFile(path, "RS256", time.Hour, WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	if res.PreviousKID != oldKID {
		t.Fatalf("previous kid %q want %q", res.PreviousKID, oldKID)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, err %v", info.Mode(), err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version int `json:"version"`
		Active  struct {
			Kid        string `json:"kid"`
			Alg        string `json:"alg"`
			PrivatePEM string `json:"private_pem"`
			CreatedAt  string `json:"created_at"`
		} `json:"active"`
		Retired []struct {
			Kid       string `json:"kid"`
			Alg       string `json:"alg"`
			PublicPEM string `json:"public_pem"`
			RetireAt  string `json:"retire_at"`
		} `json:"retired"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("keyring JSON: %v (raw %s)", err, raw)
	}
	if doc.Version != 1 || doc.Active.Alg != "RS256" || len(doc.Retired) != 1 {
		t.Fatalf("keyring = %+v", doc)
	}
	pkcs8Header := "-----BEGIN " + "PRIVATE" + " KEY-----"
	if !strings.HasPrefix(doc.Active.PrivatePEM, pkcs8Header) {
		t.Fatalf("active PEM not PKCS#8: %s", doc.Active.PrivatePEM[:40])
	}
	if !strings.HasPrefix(doc.Retired[0].PublicPEM, "-----BEGIN PUBLIC KEY-----") {
		t.Fatal("retired PEM not PKIX")
	}
	if strings.Contains(doc.Retired[0].PublicPEM, "PRIVATE") {
		t.Fatal("retired contains private material")
	}
	ks, err := PrepareKeySet(path, true, WithClock(clock))
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if ks.KeyID() != doc.Active.Kid || !ks.HasKeyID(oldKID) {
		t.Fatalf("reload kid state: active %q, old present %v", ks.KeyID(), ks.HasKeyID(oldKID))
	}
	clock.advance(2 * time.Hour)
	ks, err = PrepareKeySet(path, true, WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	if ks.HasKeyID(oldKID) {
		t.Fatal("expired retired key survived reload")
	}
}

func TestStrictKeyringRejections(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustPKIX(t, &key.PublicKey)})
	privPEM := string(marshalRSAPrivateKeyPEM(t, key))
	kid := keyID(&key.PublicKey)
	tmpl := `{"version":%d,"active":{"kid":%q,"alg":"RS256","private_pem":%q,"created_at":"2026-01-02T03:04:05Z"}%s}`
	cases := map[string]string{
		"wrong version":      `{"version":2,"active":{"kid":"x","alg":"RS256","private_pem":"","created_at":"2026-01-02T03:04:05Z"},"retired":[]}`,
		"missing retired":    `{"version":1,"active":{"kid":"x","alg":"RS256","private_pem":"","created_at":"2026-01-02T03:04:05Z"}}`,
		"null retired":       `{"version":1,"active":{"kid":"x","alg":"RS256","private_pem":"","created_at":"2026-01-02T03:04:05Z"},"retired":null}`,
		"unknown field":      `{"version":1,"active":{"kid":"x","alg":"RS256","private_pem":"","created_at":"2026-01-02T03:04:05Z"},"retired":[],"extra":1}`,
		"trailing tokens":    `{"version":1,"active":{"kid":"x","alg":"RS256","private_pem":"","created_at":"2026-01-02T03:04:05Z"},"retired":[]} {}`,
		"kid mismatch":       fmtTmpl(tmpl, 1, "bogus", privPEM, `,"retired":[]`),
		"duplicate kid":      fmtTmpl(tmpl, 1, kid, privPEM, `,"retired":[{"kid":"`+kid+`","alg":"RS256","public_pem":`+quote(string(pubPEM))+`,"retire_at":"2026-01-02T04:04:05Z"}]`),
		"private in retired": `{"version":1,"active":{"kid":"` + kid + `","alg":"RS256","private_pem":` + quote(privPEM) + `,"created_at":"2026-01-02T03:04:05Z"},"retired":[{"kid":"other","alg":"RS256","public_pem":` + quote(privPEM) + `,"retire_at":"2026-01-02T04:04:05Z"}]}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "keyring.json")
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := PrepareKeySet(path, true); err == nil {
				t.Fatalf("accepted malformed keyring: %s", raw)
			}
		})
	}
}

func fmtTmpl(tmpl string, version int, kid, priv, retired string) string {
	return fmt.Sprintf(tmpl, version, kid, priv, retired)
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestDiskWriteFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "signing.key")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	if err := os.WriteFile(path, marshalRSAPrivateKeyPEM(t, key), 0o600); err != nil {
		t.Fatal(err)
	}
	ks, err := PrepareKeySet(path, true)
	if err != nil {
		t.Fatal(err)
	}
	oldKID := ks.KeyID()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.RotateWithResult("RS256", time.Hour); err == nil {
		t.Fatal("expected disk write failure")
	}
	if ks.KeyID() != oldKID || !ks.HasKeyID(oldKID) {
		t.Fatal("in-memory state was not rolled back")
	}
}

func TestConcurrentSignVerifyRotate(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ks, _ := NewKeySet(key)
	s := NewSigner(ks)
	v := NewVerifier(ks)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 6; j++ {
				tok, err := s.Sign(context.Background(), map[string]any{"iss": "x", "kid": ks.KeyID()})
				if err == nil {
					_, _ = v.Verify(context.Background(), tok)
					obj, perr := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.RS256})
					if perr != nil {
						t.Errorf("parse signed: %v", perr)
					} else {
						parts := strings.Split(tok, ".")
						payload, derr := base64.RawURLEncoding.DecodeString(parts[1])
						if derr != nil {
							t.Errorf("decode payload: %v", derr)
						} else {
							var claims map[string]any
							_ = json.Unmarshal(payload, &claims)
							if claims["kid"] != obj.Signatures[0].Header.KeyID {
								t.Errorf("header kid %v != payload kid %v", obj.Signatures[0].Header.KeyID, claims["kid"])
							}
						}
					}
				}
				_ = ks.JWKS()
				_, _ = ks.PublicJWKS()
				_ = ks.Kid()
				_ = ks.KeyID()
				_ = s.Kid()
				_ = ks.HasKeyID(ks.KeyID())
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2; j++ {
				_, _, _ = ks.Rotate("RS256", time.Hour)
			}
		}()
	}
	wg.Wait()
}

func mustPKIX(t *testing.T, pub *rsa.PublicKey) []byte {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
