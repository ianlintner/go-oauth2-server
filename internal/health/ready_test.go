package health_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/health"
)

func serve(h http.Handler, method string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, "/ready", nil))
	return rec
}

func TestReadyHandlerOKWhenDependencyUp(t *testing.T) {
	rec := serve(health.NewReadyHandler(func(context.Context) error { return nil }, nil), http.MethodGet)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "ready" {
		t.Fatalf("body = %v", body)
	}
	checks, ok := body["checks"].(map[string]any)
	if !ok || checks["database"] != "ok" {
		t.Fatalf("body = %v, want checks.database ok", body)
	}
	if len(body) != 2 {
		t.Fatalf("body = %v, want exactly status and checks", body)
	}
	if _, ok := body["conformance"]; ok {
		t.Fatalf("test-mode detail present with no conformance detail: %v", body)
	}
}

func TestReadyHandlerReports503WhenDependencyDown(t *testing.T) {
	down := errors.New("dial tcp 10.1.2.3:5432: password authentication failed for user admin")
	rec := serve(health.NewReadyHandler(func(context.Context) error { return down }, nil), http.MethodGet)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] == "ready" {
		t.Fatalf("body = %v, must not report ready", body)
	}
	checks, ok := body["checks"].(map[string]any)
	if !ok || checks["database"] == "ok" {
		t.Fatalf("body = %v, want checks.database not ok", body)
	}
	if text := rec.Body.String(); contains(text, "10.1.2.3") || contains(text, "password") {
		t.Fatalf("readiness body leaks dependency detail: %s", text)
	}
	if _, ok := body["conformance"]; ok {
		t.Fatalf("readiness failure leaks test-mode detail: %v", body)
	}
}

func TestReadyHandlerReportsConformanceDetail(t *testing.T) {
	detail := &health.ConformanceDetail{
		SeedApplied:   true,
		Clients:       7,
		Users:         3,
		SigningKeyIDs: []string{"kid-1"},
	}
	rec := serve(health.NewReadyHandler(func(context.Context) error { return nil }, detail), http.MethodGet)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body struct {
		Status      string            `json:"status"`
		Checks      map[string]string `json:"checks"`
		Conformance *struct {
			SeedApplied   bool     `json:"seed_applied"`
			Clients       int      `json:"clients"`
			Users         int      `json:"users"`
			SigningKeyIDs []string `json:"signing_key_ids"`
		} `json:"conformance"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "ready" || body.Checks["database"] != "ok" || body.Conformance == nil {
		t.Fatalf("body = %s, want ready with conformance detail", rec.Body.String())
	}
	if !body.Conformance.SeedApplied || body.Conformance.Clients != 7 || body.Conformance.Users != 3 ||
		!reflect.DeepEqual(body.Conformance.SigningKeyIDs, detail.SigningKeyIDs) {
		t.Fatalf("conformance detail = %+v", body.Conformance)
	}
	// The MUST NOT scenario closes the object: no extra fields, and only short
	// identifier characters in kids (no key material).
	var raw map[string]map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &raw)
	if len(raw["conformance"]) != 4 {
		t.Fatalf("conformance object has unknown fields: %v", raw["conformance"])
	}
}

func TestReadyHandlerRejectsNonGet(t *testing.T) {
	rec := serve(health.NewReadyHandler(func(context.Context) error { return nil }, nil), http.MethodPost)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
