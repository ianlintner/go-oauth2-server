package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLegacyKey(t *testing.T, dir string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "signing.key")
	raw := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runRotateKey(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRotateKeyCLIUpgradesLegacy(t *testing.T) {
	path := writeLegacyKey(t, t.TempDir())
	code, stdout, stderr := runCLI(t, "--key-file", path)
	if code != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if strings.Count(strings.TrimSpace(stdout), "\n") != 0 {
		t.Fatalf("stdout not one line: %q", stdout)
	}
	var res struct {
		NewKID      string  `json:"new_kid"`
		PreviousKID string  `json:"previous_kid"`
		RetireAt    *string `json:"retire_at"`
	}
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("stdout JSON: %v (%q)", err, stdout)
	}
	if res.NewKID == "" || res.PreviousKID == "" || res.NewKID == res.PreviousKID || res.RetireAt == nil {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(stdout, "PRIVATE KEY") || strings.Contains(stdout, "private") {
		t.Fatalf("stdout contains private material: %q", stdout)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"version":1`) {
		t.Fatalf("file not upgraded: %s", data)
	}
}

func TestRotateKeyCLIFallbackAndGraceZero(t *testing.T) {
	path := writeLegacyKey(t, t.TempDir())
	t.Setenv("OAUTH2_SIGNING_KEY_FILE", path)
	code, stdout, stderr := runCLI(t, "--grace", "0s")
	if code != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 {
		t.Fatalf("result keys = %v", res)
	}
	if v, ok := res["retire_at"]; !ok || v != nil {
		t.Fatalf("retire_at = %v, want null", v)
	}
}

func TestRotateKeyCLIUsageErrors(t *testing.T) {
	path := writeLegacyKey(t, t.TempDir())
	cases := [][]string{
		{},
		{"--key-file", path, "--grace", "-1s"},
		{"--key-file", path, "--grace", "8761h"},
		{"--key-file", path, "extra"},
		{"--bogus"},
	}
	for _, args := range cases {
		code, out, errOut := runCLI(t, args...)
		if code != 2 {
			t.Fatalf("args %v: exit %d, stdout %q stderr %q", args, code, out, errOut)
		}
		if out != "" {
			t.Fatalf("args %v wrote stdout %q", args, out)
		}
	}
}

func TestRotateKeyCLIFileErrors(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, []byte("placeholder-key-material"), 0o644); err != nil {
		t.Fatal(err)
	}
	placeholder := filepath.Join(dir, "placeholder")
	if err := os.WriteFile(placeholder, []byte("placeholder-key-material"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(placeholder, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{missing, empty, loose, placeholder, link} {
		code, out, _ := runCLI(t, "--key-file", path)
		if code != 1 {
			t.Fatalf("path %s: exit %d want 1", path, code)
		}
		if out != "" {
			t.Fatalf("path %s wrote stdout %q", path, out)
		}
	}
}
