package app_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestStorageFaultEndToEnd boots the process with real seeded storage and
// proves the conformance toggle reaches the SUT's own readiness probe without
// disturbing liveness, the store, or the ability to recover.
func TestStorageFaultEndToEnd(t *testing.T) {
	env := devEnv(t)
	writeSeed(t, env, seedBody)
	r := boot(t, env)

	postFault := func(enabled string) (int, map[string]any) {
		t.Helper()
		resp, err := http.Post(r.base+"/conformance/storage-fault", "application/json",
			strings.NewReader(`{"enabled":`+enabled+`}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var body map[string]any
		if err := json.Unmarshal(b, &body); err != nil {
			t.Fatalf("body %q is not JSON: %v", b, err)
		}
		return resp.StatusCode, body
	}

	if code, body := postFault("true"); code != http.StatusOK || body["enabled"] != true {
		t.Fatalf("fault on = %d %v", code, body)
	}
	code, _, body := getJSON(t, r.base+"/ready")
	if code != http.StatusServiceUnavailable || body["checks"].(map[string]any)["database"] == "ok" {
		t.Fatalf("/ready with fault = %d %v, want 503", code, body)
	}
	if code, _, _ := getJSON(t, r.base+"/health"); code != http.StatusOK {
		t.Fatalf("/health with fault = %d, want 200", code)
	}
	if code, _, _ := getJSON(t, r.base+"/events/health"); code != http.StatusOK {
		t.Fatalf("/events/health = %d, want 200", code)
	}
	if code, body := postFault("false"); code != http.StatusOK || body["enabled"] != false {
		t.Fatalf("fault off = %d %v", code, body)
	}
	if code, _, body := getJSON(t, r.base+"/ready"); code != http.StatusOK || body["status"] != "ready" {
		t.Fatalf("/ready restored = %d %v", code, body)
	}
}
