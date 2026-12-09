package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
)

// errStorageFault is the readiness ping's conformance-only injected failure.
// It is never sent to a client; only the readiness status/checks reveal it.
var errStorageFault = errors.New("conformance storage fault injected")

// storageFault is a process-local toggle owned by the router. It starts false
// and is reset by a restart. Only requests to the conformance-only toggle can
// change it; no production configuration mounts that path.
type storageFault struct{ enabled atomic.Bool }

func (f *storageFault) set(enabled bool) { f.enabled.Store(enabled) }

// wrapPing injects the fault into the SUT's own readiness check. The real
// storage ping is untouched: this is a conformance-only wrapper, so a fault
// cannot corrupt or close the store that serves OAuth requests.
func (f *storageFault) wrapPing(ping func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		if f.enabled.Load() {
			return errStorageFault
		}
		return ping(ctx)
	}
}

// storageFaultHandler implements contract/sut-interface.md §7.9. It accepts a
// single JSON object with exactly one boolean "enabled" key and answers 200
// with that state. Everything else is 400 and changes nothing.
func storageFaultHandler(f *storageFault) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		// Bound the body so an oversized request cannot exhaust memory; a JSON
		// object with one boolean field is a handful of bytes.
		body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		if err != nil || len(body) > 4096 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		var input struct {
			Enabled *bool `json:"enabled"`
		}
		if err := dec.Decode(&input); err != nil || input.Enabled == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		// Reject trailing JSON values: the contract specifies one object.
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		f.set(*input.Enabled)
		writeJSON(w, http.StatusOK, map[string]bool{"enabled": *input.Enabled})
	}
}
