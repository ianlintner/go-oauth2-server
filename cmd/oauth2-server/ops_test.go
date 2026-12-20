package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/buildinfo"
)

func runOps(t *testing.T, fn func([]string, io.Writer, io.Writer) int, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := fn(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestVersionCLI(t *testing.T) {
	for _, args := range [][]string{nil, {}} {
		code, stdout, stderr := runOps(t, runVersion, args...)
		if code != 0 {
			t.Fatalf("version %v: exit %d, stderr %s", args, code, stderr)
		}
		if !strings.Contains(stdout, buildinfo.Version) || !strings.Contains(stdout, "commit=") {
			t.Fatalf("version %v stdout = %q", args, stdout)
		}
	}
	if code, _, _ := runOps(t, runVersion, "extra"); code != 2 {
		t.Fatalf("version with positional arg: exit %d, want 2", code)
	}
}

func TestHealthcheckOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	code, _, stderr := runOps(t, runHealthcheck, "--url", srv.URL)
	if code != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
}

func TestHealthcheckNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	code, _, _ := runOps(t, runHealthcheck, "--url", srv.URL)
	if code != 1 {
		t.Fatalf("503: exit %d, want 1", code)
	}
}

func TestHealthcheckRedirectRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	code, _, _ := runOps(t, runHealthcheck, "--url", srv.URL)
	if code != 1 {
		t.Fatalf("302 redirect: exit %d, want 1", code)
	}
}

func TestHealthcheckTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()
	code, _, _ := runOps(t, runHealthcheck, "--url", srv.URL, "--timeout", "50ms")
	if code != 1 {
		t.Fatalf("timeout: exit %d, want 1", code)
	}
}

func TestHealthcheckUsageErrors(t *testing.T) {
	cases := [][]string{
		{"--timeout", "0s"},
		{"--timeout", "-1s"},
		{"--url", "ftp://example.com/health"},
		{"--url", "not-a-url"},
		{"extra"},
	}
	for _, args := range cases {
		if code, _, _ := runOps(t, runHealthcheck, args...); code != 2 {
			t.Fatalf("args %v: exit %d, want 2", args, code)
		}
	}
}

func TestHealthcheckAddrNormalization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := u.Port()
	for _, addr := range []string{
		u.Host,
		"0.0.0.0:" + port,
		":" + port,
		"[::]:" + port,
	} {
		t.Setenv("OAUTH2_ADDR", addr)
		code, _, stderr := runOps(t, runHealthcheck)
		if code != 0 {
			t.Fatalf("addr %q: exit %d, stderr %s", addr, code, stderr)
		}
	}
	// A URL in OAUTH2_ADDR is a usage error.
	t.Setenv("OAUTH2_ADDR", srv.URL)
	if code, _, _ := runOps(t, runHealthcheck); code != 2 {
		t.Fatalf("URL in OAUTH2_ADDR: exit %d, want 2", code)
	}
}

func TestHealthcheckURLUsedVerbatim(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	code, _, _ := runOps(t, runHealthcheck, "--url", srv.URL+"/ready")
	if code != 0 || gotPath != "/ready" {
		t.Fatalf("exit %d, path %q, want /ready (no /health appended)", code, gotPath)
	}
}
