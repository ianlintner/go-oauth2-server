// Package server_test proves the assembled HTTP mux serves health and that the
// server boots through the same handler wiring main uses.
package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/health"
	"github.com/ianlintner/go-oauth2-server/internal/server"
)

func TestRouterServesHealthz(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)

	server.NewRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d (body %q)", rec.Code, http.StatusOK, rec.Body.String())
	}

	var body struct {
		Status    string `json:"status"`
		Service   string `json:"service"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if body.Status != "ok" || body.Service == "" || body.Timestamp == "" {
		t.Fatalf("liveness body = %+v, want status/service/timestamp", body)
	}
}

func TestRouterServesLivenessAndReadiness(t *testing.T) {
	h := server.New(server.Deps{
		Conformance: true,
		ConformanceDetail: &health.ConformanceDetail{
			SeedApplied: true, Clients: 1, Users: 1, SigningKeyIDs: []string{"kid-1"},
		},
	})
	for _, path := range []string{"/health", "/healthz"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "conformance") {
			t.Fatalf("GET %s = %d %s, want storage-free liveness", path, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ready"`) ||
		!strings.Contains(rec.Body.String(), "signing_key_ids") {
		t.Fatalf("GET /ready = %d %s, want readiness with conformance detail", rec.Code, rec.Body.String())
	}
}

// The bootstrap deliberately exposes no OAuth grants: a token request must not
// be served, so an implementation card cannot mistake the skeleton for working
// OAuth behavior.
func TestRouterDoesNotServeTokenEndpointYet(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)

	server.NewRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST /oauth/token status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}
