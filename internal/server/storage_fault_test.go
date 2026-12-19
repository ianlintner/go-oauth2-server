package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/server"
)

// faultEnv is a conformance router with a real, healthy ping seam. Each test
// builds its own router so the process-local fault cannot leak between tests.
type faultEnv struct {
	h http.Handler
}

func newFaultEnv(conformance, mtls bool) *faultEnv {
	deps := server.Deps{
		Conformance: conformance,
		Ping: func(context.Context) error {
			return nil
		},
	}
	if mtls {
		deps.MTLSBaseURL = "https://127.0.0.1:8443"
	}
	return &faultEnv{h: server.New(deps)}
}

func (e *faultEnv) request(method, path, body, contentType string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func postJSON(e *faultEnv, path, body string) *httptest.ResponseRecorder {
	return e.request(http.MethodPost, path, body, "application/json")
}

func TestStorageFaultCapabilityAdvertised(t *testing.T) {
	for _, tc := range []struct {
		name string
		mtls bool
		want []string
	}{
		{"without mtls", false, []string{"storage-fault", "step-up-acr-login", "step-up-protected-resource"}},
		{"with mtls", true, []string{"mtls", "storage-fault", "step-up-acr-login", "step-up-protected-resource"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newFaultEnv(true, tc.mtls)
			doc := jsonBody(t, e.request(http.MethodGet, "/conformance/capabilities", "", ""))
			if doc["interface_version"] != float64(2) {
				t.Fatalf("doc = %v", doc)
			}
			caps, _ := doc["capabilities"].([]any)
			if len(caps) != len(tc.want) {
				t.Fatalf("capabilities = %v, want %v", caps, tc.want)
			}
			for i := range caps {
				if caps[i] != tc.want[i] {
					t.Fatalf("capabilities = %v, want %v", caps, tc.want)
				}
			}
			if tc.mtls {
				if m, _ := doc["mtls"].(map[string]any); m["base_url"] != "https://127.0.0.1:8443" {
					t.Fatalf("mtls = %v", doc["mtls"])
				}
			} else if _, ok := doc["mtls"]; ok {
				t.Fatalf("mtls advertised without listener: %v", doc)
			}
		})
	}
}

func TestStorageFaultToggleAndReadiness(t *testing.T) {
	e := newFaultEnv(true, false)

	if rec := e.request(http.MethodGet, "/ready", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("initial /ready = %d %q", rec.Code, rec.Body.String())
	}

	rec := postJSON(e, "/conformance/storage-fault", `{"enabled":true}`)
	if rec.Code != http.StatusOK || jsonBody(t, rec)["enabled"] != true {
		t.Fatalf("fault on = %d %q", rec.Code, rec.Body.String())
	}
	rec = e.request(http.MethodGet, "/ready", "", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/ready with fault = %d %q, want 503", rec.Code, rec.Body.String())
	}
	if doc := jsonBody(t, rec); doc["checks"].(map[string]any)["database"] == "ok" || doc["status"] == "ready" {
		t.Fatalf("/ready with fault = %v, want unhealthy body", doc)
	}
	// Liveness stays green so restart polling is never blocked by a fault.
	if rec := e.request(http.MethodGet, "/health", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("/health with fault = %d %q", rec.Code, rec.Body.String())
	}
	if rec := e.request(http.MethodGet, "/healthz", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("/healthz with fault = %d %q", rec.Code, rec.Body.String())
	}

	rec = postJSON(e, "/conformance/storage-fault", `{"enabled":false}`)
	if rec.Code != http.StatusOK || jsonBody(t, rec)["enabled"] != false {
		t.Fatalf("fault off = %d %q", rec.Code, rec.Body.String())
	}
	rec = e.request(http.MethodGet, "/ready", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("/ready after restore = %d %q", rec.Code, rec.Body.String())
	}
	doc := jsonBody(t, rec)
	if doc["status"] != "ready" || doc["checks"].(map[string]any)["database"] != "ok" {
		t.Fatalf("/ready after restore = %v", doc)
	}
}

func TestStorageFaultRejectsBadInputWithoutChangingState(t *testing.T) {
	e := newFaultEnv(true, false)
	for _, tc := range []struct {
		name, body, contentType string
	}{
		{"empty body", "", "application/json"},
		{"malformed json", `{"enabled":`, "application/json"},
		{"missing key", `{}`, "application/json"},
		{"non-boolean", `{"enabled":"true"}`, "application/json"},
		{"number", `{"enabled":1}`, "application/json"},
		{"null", `{"enabled":null}`, "application/json"},
		{"array", `[]`, "application/json"},
		{"extra keys", `{"enabled":true,"extra":1}`, "application/json"},
		{"case-variant key", `{"ENABLED":true}`, "application/json"},
		{"mixed-case key", `{"Enabled":true}`, "application/json"},
		{"duplicate keys", `{"enabled":false,"enabled":true}`, "application/json"},
		{"duplicate keys reversed", `{"enabled":true,"enabled":false}`, "application/json"},
		{"trailing value", `{"enabled":true} {"enabled":false}`, "application/json"},
		{"trailing junk", `{"enabled":true}x`, "application/json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := e.request(http.MethodPost, "/conformance/storage-fault", tc.body, tc.contentType)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d %q, want 400", rec.Code, rec.Body.String())
			}
			if _, ok := jsonBody(t, rec)["enabled"]; ok {
				t.Fatalf("error body must not report enabled: %s", rec.Body.String())
			}
			if rec := e.request(http.MethodGet, "/ready", "", ""); rec.Code != http.StatusOK {
				t.Fatalf("bad input changed readiness: %d %q", rec.Code, rec.Body.String())
			}
		})
	}
	// A correctly enabled fault survives rejected attempts to clear it.
	postJSON(e, "/conformance/storage-fault", `{"enabled":true}`)
	for _, body := range []string{`{}`, `{"enabled":1}`, `{"enabled":`} {
		postJSON(e, "/conformance/storage-fault", body)
	}
	if rec := e.request(http.MethodGet, "/ready", "", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("bad input cleared the fault: %d %q", rec.Code, rec.Body.String())
	}
}

func TestStorageFaultOnlyInConformanceMode(t *testing.T) {
	prod := newFaultEnv(false, false)
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		if rec := prod.request(method, "/conformance/storage-fault", `{"enabled":true}`, "application/json"); rec.Code != http.StatusNotFound {
			t.Fatalf("%s outside conformance = %d %q, want 404", method, rec.Code, rec.Body.String())
		}
	}
	if rec := prod.request(http.MethodGet, "/conformance/capabilities", "", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("capabilities outside conformance = %d %q, want 404", rec.Code, rec.Body.String())
	}
}

func TestEventsHealthDisabledShape(t *testing.T) {
	for _, conformance := range []bool{false, true} {
		e := newFaultEnv(conformance, false)
		rec := e.request(http.MethodGet, "/events/health", "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("conformance=%v status = %d %q", conformance, rec.Code, rec.Body.String())
		}
		doc := jsonBody(t, rec)
		if enabled, ok := doc["enabled"].(bool); !ok || enabled {
			t.Fatalf("conformance=%v enabled = %v, want false (no event ingest in Go)", conformance, doc["enabled"])
		}
		if plugins, ok := doc["plugins"].([]any); !ok || len(plugins) != 0 {
			t.Fatalf("conformance=%v plugins = %v, want []", conformance, doc["plugins"])
		}
	}
}

// Guard that the whole body stays a JSON object with no secret-bearing keys.
func TestEventsHealthHasNoSecrets(t *testing.T) {
	rec := newFaultEnv(true, false).request(http.MethodGet, "/events/health", "", "")
	var body map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 2 || body["enabled"] == nil || body["plugins"] == nil {
		t.Fatalf("body = %v, want exactly enabled and plugins", body)
	}
}
