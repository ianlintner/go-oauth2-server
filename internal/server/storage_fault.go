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
		// Parse the outer object as raw tokens so keys are matched exactly and
		// duplicate members are rejected: decoding into a struct would accept
		// case-insensitive keys and silently last-win on duplicates (§7.9
		// requires 400/no-state-change for anything but one boolean "enabled").
		enabled, err := decodeStorageFaultBody(body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		f.set(enabled)
		writeJSON(w, http.StatusOK, map[string]bool{"enabled": enabled})
	}
}

// decodeStorageFaultBody accepts exactly one JSON object with one member whose
// key is the exact, case-sensitive string "enabled" and whose value is a JSON
// boolean. Any other token shape, extra member, duplicate member or trailing
// value is rejected.
func decodeStorageFaultBody(body []byte) (bool, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return false, errors.New("not an object")
	}
	if !dec.More() {
		return false, errors.New("empty object")
	}
	tok, err = dec.Token()
	if err != nil {
		return false, err
	}
	key, ok := tok.(string)
	if !ok || key != "enabled" {
		return false, errors.New("unexpected key")
	}
	var value json.RawMessage
	if err := dec.Decode(&value); err != nil {
		return false, err
	}
	var enabled bool
	if err := json.Unmarshal(value, &enabled); err != nil {
		return false, err
	}
	// json.Unmarshal into bool rejects strings/numbers/null/objects/arrays, but
	// guard the literal spelling too so only true/false tokens are accepted.
	if string(value) != "true" && string(value) != "false" {
		return false, errors.New("not a boolean literal")
	}
	if dec.More() {
		return false, errors.New("extra member")
	}
	if tok, err = dec.Token(); err != nil {
		return false, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return false, errors.New("unterminated object")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return false, errors.New("trailing value")
	}
	return enabled, nil
}
