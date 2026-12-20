package observability

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTraceCorrelationAcceptsOnlyValidTraceparent(t *testing.T) {
	var b bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&b, nil))
	handler := Trace(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	id := "0123456789abcdef0123456789abcdef"
	req := httptest.NewRequest("GET", "/health?token=must-not-log", nil)
	req.Header.Set("traceparent", "00-"+id+"-0123456789abcdef-01")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if !strings.Contains(b.String(), id) || strings.Contains(b.String(), "must-not-log") {
		t.Fatalf("trace log: %s", b.String())
	}
	b.Reset()
	req.Header.Set("traceparent", "00-invalid-0123456789abcdef-01")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if b.Len() != 0 {
		t.Fatalf("untrusted trace id logged: %s", b.String())
	}
}

func TestTraceIDAndRoute(t *testing.T) {
	const id = "0123456789abcdeffedcba9876543210"
	const span = "0123456789abcdef"
	const valid = "00-" + id + "-" + span + "-ff"
	var log bytes.Buffer
	mux := http.NewServeMux()
	mux.HandleFunc("/items/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	handler := Trace(slog.New(slog.NewTextHandler(&log, nil)), mux)
	request := func(value string) {
		log.Reset()
		r := httptest.NewRequest("GET", "/items/private?token=secret", nil)
		r.Header.Set("traceparent", value)
		handler.ServeHTTP(httptest.NewRecorder(), r)
	}
	if got := traceID(valid); got != id {
		t.Fatalf("traceID = %q, want %q", got, id)
	}
	request(valid)
	if got := log.String(); !strings.Contains(got, "trace_id="+id) || !strings.Contains(got, "route=/items/{id}") ||
		strings.Contains(got, "private") || strings.Contains(got, "secret") || strings.Contains(got, valid) {
		t.Errorf("trace log = %q", got)
	}
	for _, value := range []string{
		"", "malformed", "01" + valid[2:], valid + "-extra",
		"00-\r\n" + id[2:] + "-" + span + "-01",
		"00-" + id + "-\x00" + span[1:] + "-01",
		"00-" + strings.ToUpper(id) + "-" + span + "-01",
		"00-" + id + "-" + strings.ToUpper(span) + "-01",
		"00-" + id + "-" + span + "-FF",
		"00-" + strings.Repeat("0", 32) + "-" + span + "-01",
		"00-" + id + "-" + strings.Repeat("0", 16) + "-01",
		"00-" + id[1:] + "-" + span + "-01", "00-" + id + "-" + span[1:] + "-01",
		valid[:len(valid)-2], valid + "0", valid[:len(valid)-2] + "zz",
	} {
		if got := traceID(value); got != "" {
			t.Errorf("traceID(%q) = %q", value, got)
		}
		request(value)
		if log.Len() != 0 {
			t.Errorf("logged invalid traceparent %q: %q", value, log.String())
		}
	}
}
