// Package health serves the unauthenticated liveness and readiness probes
// specified by the operations profile. Liveness never consults storage;
// readiness reports the storage ping and, only in conformance mode, non-secret
// test fixture detail.
package health

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"
)

const serviceName = "go-oauth2-server"

// ConformanceDetail is non-secret test fixture metadata exposed on /ready only
// when the server runs in conformance mode. It deliberately excludes every
// secret, including client secrets and private signing keys.
type ConformanceDetail struct {
	SeedApplied   bool     `json:"seed_applied"`
	Clients       int      `json:"clients"`
	Users         int      `json:"users"`
	SigningKeyIDs []string `json:"signing_key_ids"`
}

// NewHandler serves liveness on both /health and /healthz. It takes no
// dependencies and never touches storage, so a storage outage cannot make a
// live process look dead.
func NewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Status    string `json:"status"`
			Service   string `json:"service"`
			Timestamp string `json:"timestamp"`
		}{
			Status:    "ok",
			Service:   serviceName,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	})
}

// NewReadyHandler serves readiness on /ready. A nil detail means normal mode;
// no test detail is emitted. The ping error is logged server-side but never
// included in the response body.
func NewReadyHandler(ping func(context.Context) error, detail *ConformanceDetail) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		response := struct {
			Status      string             `json:"status"`
			Checks      map[string]string  `json:"checks"`
			Conformance *ConformanceDetail `json:"conformance,omitempty"`
		}{
			Checks:      map[string]string{"database": "unavailable"},
			Conformance: nil,
		}
		if err := ping(r.Context()); err != nil {
			log.Printf("health: readiness check failed: %v", err)
			response.Status = "unavailable"
			writeJSON(w, http.StatusServiceUnavailable, response)
			return
		}
		response.Status = "ready"
		response.Checks["database"] = "ok"
		response.Conformance = detail
		writeJSON(w, http.StatusOK, response)
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Printf("health: write response: %v", err)
	}
}
