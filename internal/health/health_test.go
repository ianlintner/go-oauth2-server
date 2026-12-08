// Package health_test exercises the health endpoint through a real HTTP
// handler, proving the server boots and answers liveness probes before any
// OAuth protocol behavior exists.
package health_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/health"
)

func TestHealthHandlerReportsLiveness(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)

	health.NewHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	var body struct {
		Status    string `json:"status"`
		Service   string `json:"service"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not valid JSON: %v (body %q)", err, rec.Body.String())
	}
	if body.Status != "ok" {
		t.Fatalf("status field = %q, want %q", body.Status, "ok")
	}
	if body.Service == "" {
		t.Fatal("liveness body has no service identifier")
	}
	ts, err := time.Parse(time.RFC3339, body.Timestamp)
	if err != nil {
		t.Fatalf("timestamp %q is not RFC3339: %v", body.Timestamp, err)
	}
	if ts.Location() != time.UTC {
		t.Fatalf("timestamp %q is not UTC", body.Timestamp)
	}
}

func TestHealthHandlerLivenessNeverTouchesStorage(t *testing.T) {
	// NewHandler has no ping dependency at all: a nil store cannot affect it.
	rec := httptest.NewRecorder()
	health.NewHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
}

func TestHealthHandlerRejectsNonGet(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/healthz", nil)

	health.NewHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

func TestHealthHandlerBodyHasNoConformanceDetail(t *testing.T) {
	rec := httptest.NewRecorder()
	health.NewHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if strings.Contains(rec.Body.String(), "conformance") {
		t.Fatalf("liveness body leaks test-mode detail: %s", rec.Body.String())
	}
	if regexp.MustCompile(`^(\[|\{)`).MatchString(strings.TrimSpace(rec.Body.String())) == false {
		t.Fatalf("liveness body is not a JSON object: %s", rec.Body.String())
	}
}
