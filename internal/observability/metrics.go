// Package observability supplies bounded HTTP metrics without an external stack.
package observability

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/expfmt"
)

// Metrics owns an independent registry so server instances do not share state.
//
// The per-route families carry bounded method/route/status labels. The
// aggregate families carry no labels (except status_class on the by-class
// counter) so a single sample can be selected unambiguously: the conformance
// runner's prometheus-sample helper refuses an ambiguous match.
type Metrics struct {
	registry *prometheus.Registry
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec

	requestsTotal    prometheus.Counter
	requestsByClass  *prometheus.CounterVec
	durationTotal    prometheus.Histogram
	failedAuthsTotal prometheus.Counter
}

func New() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "oauth2_server", Name: "http_requests_total", Help: "HTTP requests by bounded route and status class."}, []string{"method", "route", "status_class"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Namespace: "oauth2_server", Name: "http_request_duration_seconds", Help: "HTTP request duration by bounded route and status class.", Buckets: prometheus.DefBuckets}, []string{"method", "route", "status_class"}),

		requestsTotal: prometheus.NewCounter(prometheus.CounterOpts{Namespace: "oauth2_server", Name: "requests_total", Help: "Total HTTP requests completed (scrapes excluded)."}),
		requestsByClass: prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "oauth2_server", Name: "requests_by_class_total", Help: "Total HTTP requests completed by status class (scrapes excluded)."}, []string{"status_class"}),
		durationTotal: prometheus.NewHistogram(prometheus.HistogramOpts{Namespace: "oauth2_server", Name: "request_duration_seconds", Help: "HTTP request duration across all routes (scrapes excluded).", Buckets: prometheus.DefBuckets}),
		failedAuthsTotal: prometheus.NewCounter(prometheus.CounterOpts{Namespace: "oauth2_server", Name: "failed_authentications_total", Help: "Rejected authentications: invalid client, invalid refresh token, invalid resource-owner credentials."}),
	}
	m.registry.MustRegister(m.requests, m.duration, m.requestsTotal, m.requestsByClass, m.durationTotal, m.failedAuthsTotal)
	return m
}

// Handler serves Prometheus text exposition. Prometheus protobuf/OpenMetrics
// negotiation can change the Content-Type; the operations contract requires
// text/plain; version=0.0.4, so only that format is offered here.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{AcceptedFormats: []expfmt.Format{expfmt.FmtText}})
}

// RecordFailedAuthentication counts exactly one rejected authentication. It is
// called at the HTTP boundary, once per rejection, never from a retry loop or
// from a service that can be reached by more than one endpoint.
func (m *Metrics) RecordFailedAuthentication() { m.failedAuthsTotal.Inc() }

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
		w.ResponseWriter.WriteHeader(code)
	}
}
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Wrap uses ServeMux's matched pattern, never the request URL, as a label.
// Scrapes are excluded so polling frequency cannot dominate service telemetry.
func (m *Metrics) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		method := r.Method
		if method != http.MethodGet && method != http.MethodPost {
			method = "other"
		}
		// #nosec G115 -- sw.status is an HTTP status code (100..599), so status/100 is 1..5.
		statusClass := string('0'+rune(sw.status/100)) + "xx"
		labels := []string{method, route, statusClass}
		m.requests.WithLabelValues(labels...).Inc()
		m.duration.WithLabelValues(labels...).Observe(time.Since(start).Seconds())
		m.requestsTotal.Inc()
		m.requestsByClass.WithLabelValues(statusClass).Inc()
		m.durationTotal.Observe(time.Since(start).Seconds())
	})
}
