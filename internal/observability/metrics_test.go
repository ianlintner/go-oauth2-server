package observability_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/observability"
)

func TestAggregateFamiliesExposeSingleSamples(t *testing.T) {
	m := observability.New()
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	h = m.Wrap(h)
	for i := 0; i < 3; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/thing", nil))
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, family := range []string{
		"oauth2_server_requests_total",
		"oauth2_server_requests_by_class_total",
		"oauth2_server_request_duration_seconds_count",
		"oauth2_server_request_duration_seconds_bucket",
		"oauth2_server_failed_authentications_total",
	} {
		if !strings.Contains(body, "\n"+family) && !strings.HasPrefix(body, family) {
			t.Fatalf("missing %s in exposition:\n%s", family, body)
		}
	}
	if n := strings.Count(body, "\noauth2_server_requests_total "); n != 1 {
		t.Fatalf("requestsTotal samples = %d, want 1:\n%s", n, body)
	}
	if n := strings.Count(body, "\noauth2_server_failed_authentications_total "); n != 1 {
		t.Fatalf("failedAuthentications samples = %d, want 1:\n%s", n, body)
	}
	if !strings.Contains(body, `oauth2_server_requests_by_class_total{status_class="2xx"} 3`) {
		t.Fatalf("missing 2xx aggregate series:\n%s", body)
	}
	if !strings.Contains(body, `oauth2_server_request_duration_seconds_bucket{le="+Inf"} 3`) {
		t.Fatalf("missing +Inf bucket:\n%s", body)
	}
}

func TestMetricsTextExpositionContentType(t *testing.T) {
	m := observability.New()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Accept", "text/plain; version=0.0.4")
	m.Handler().ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("Content-Type = %q, want text/plain; version=0.0.4", ct)
	}
}

func TestFailedAuthenticationCounter(t *testing.T) {
	m := observability.New()
	m.RecordFailedAuthentication()
	m.RecordFailedAuthentication()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "\noauth2_server_failed_authentications_total 2") &&
		!strings.HasPrefix(rec.Body.String(), "oauth2_server_failed_authentications_total 2") {
		t.Fatalf("counter not incremented:\n%s", rec.Body.String())
	}
}
