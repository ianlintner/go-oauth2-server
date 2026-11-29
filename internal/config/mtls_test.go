package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/config"
	"github.com/ianlintner/go-oauth2-server/internal/mtls/mtlstest"
)

// mtlsEnv returns a production environment with a complete, valid mTLS
// configuration backed by freshly generated test PKI.
func mtlsEnv(t *testing.T) map[string]string {
	t.Helper()
	m := productionEnv(t)
	dir := t.TempDir()
	ca := mtlstest.NewCA(t, "ca")
	cert, key := mtlstest.WriteKeyPair(t, dir, ca.Server(t))
	m["OAUTH2_MTLS_ADDR"] = "127.0.0.1:8443"
	m["OAUTH2_MTLS_CERT"], m["OAUTH2_MTLS_KEY"] = cert, key
	m["OAUTH2_MTLS_CLIENT_CA_FILE"] = mtlstest.WriteCA(t, dir, ca)
	m["OAUTH2_MTLS_BASE_URL"] = "https://auth.example.com:8443"
	return m
}

func TestMTLSOffByDefault(t *testing.T) {
	cfg, err := config.Load(env(productionEnv(t)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MTLSEnabled() {
		t.Fatal("mTLS listener enabled without configuration")
	}
}

func TestMTLSValidConfig(t *testing.T) {
	cfg, err := config.Load(env(mtlsEnv(t)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.MTLSEnabled() || cfg.MTLSBaseURL != "https://auth.example.com:8443" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestMTLSRejectsPartialAndMalformed(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(m map[string]string)
		want   string
	}{
		{"cert without addr", func(m map[string]string) { delete(m, "OAUTH2_MTLS_ADDR") }, "OAUTH2_MTLS_ADDR is not"},
		{"missing cert", func(m map[string]string) { delete(m, "OAUTH2_MTLS_CERT") }, "OAUTH2_MTLS_CERT is required"},
		{"missing key", func(m map[string]string) { delete(m, "OAUTH2_MTLS_KEY") }, "OAUTH2_MTLS_KEY is required"},
		{"missing ca", func(m map[string]string) { delete(m, "OAUTH2_MTLS_CLIENT_CA_FILE") }, "OAUTH2_MTLS_CLIENT_CA_FILE is required"},
		{"missing base url", func(m map[string]string) { delete(m, "OAUTH2_MTLS_BASE_URL") }, "OAUTH2_MTLS_BASE_URL is required"},
		{"same addr as main", func(m map[string]string) { m["OAUTH2_ADDR"] = m["OAUTH2_MTLS_ADDR"] }, "must differ from OAUTH2_ADDR"},
		{"http base url", func(m map[string]string) { m["OAUTH2_MTLS_BASE_URL"] = "http://auth.example.com:8443" }, "absolute https URL"},
		{"base url with path", func(m map[string]string) { m["OAUTH2_MTLS_BASE_URL"] = "https://auth.example.com/x" }, "origin only"},
		{"cert file missing", func(m map[string]string) { m["OAUTH2_MTLS_CERT"] = "/nonexistent/cert.pem" }, "readable files"},
		{"cert/key mismatch", func(m map[string]string) {
			other := mtlstest.NewCA(t, "o")
			c, _ := mtlstest.WriteKeyPair(t, t.TempDir(), other.Server(t))
			m["OAUTH2_MTLS_CERT"] = c
		}, "valid certificate and key pair"},
		{"key world readable", func(m map[string]string) { _ = os.Chmod(m["OAUTH2_MTLS_KEY"], 0o644) }, "not be accessible by group or other"},
		{"ca not pem", func(m map[string]string) {
			p := filepath.Join(t.TempDir(), "ca.pem")
			_ = os.WriteFile(p, []byte("nope"), 0o600)
			m["OAUTH2_MTLS_CLIENT_CA_FILE"] = p
		}, "PEM CA certificate"},
		{"ca file holds a private key", func(m map[string]string) {
			b, _ := os.ReadFile(m["OAUTH2_MTLS_KEY"])
			ca, _ := os.ReadFile(m["OAUTH2_MTLS_CLIENT_CA_FILE"])
			p := filepath.Join(t.TempDir(), "ca.pem")
			_ = os.WriteFile(p, append(ca, b...), 0o600)
			m["OAUTH2_MTLS_CLIENT_CA_FILE"] = p
		}, "private key material"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := mtlsEnv(t)
			tc.mutate(m)
			_, err := config.Load(env(m))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestMTLSConformanceModeMayTakeCAFromSeed(t *testing.T) {
	m := mtlsEnv(t)
	m["OAUTH2_ENVIRONMENT"] = "development"
	m["OAUTH2_ISSUER"] = "https://localhost:8443"
	m["OAUTH2_STORAGE_DSN"] = ""
	m["OAUTH2_CONFORMANCE_MODE"] = "1"
	m["OAUTH2_CONFORMANCE_SEED"] = "seed.yaml"
	delete(m, "OAUTH2_MTLS_CLIENT_CA_FILE")
	if _, err := config.Load(env(m)); err != nil {
		t.Fatalf("conformance mode without CA file: %v", err)
	}
}
