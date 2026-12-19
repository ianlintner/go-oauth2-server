package server_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

const (
	rotationPath = "/conformance/rotate-signing-key"
	rotationBody = `{"alg":"RS256","grace_seconds":0}`
)

// Count calls at the mutation boundary, including attempts that would fail.
type recordingRotator struct {
	calls int
	alg   string
	grace time.Duration
	err   error
}

func (r *recordingRotator) Rotate(alg string, grace time.Duration) (string, string, error) {
	r.calls++
	r.alg, r.grace = alg, grace
	return "new", "old", r.err
}

func rotationRequest(h http.Handler, method, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, rotationPath, strings.NewReader(body)))
	return rec
}

func checkRotationResponse(t *testing.T, rec *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	if rec.Code != status || rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("want %d JSON/no-store, got %d %v %q", status, rec.Code, rec.Header(), rec.Body.String())
	}
	return jsonBody(t, rec)
}

func TestRotationGates(t *testing.T) {
	r := &recordingRotator{}
	for _, deps := range []server.Deps{{KeyRotator: r}, {Conformance: true}} {
		h := server.New(deps)
		for _, method := range []string{"GET", "POST"} {
			if rec := rotationRequest(h, method, rotationBody); rec.Code != http.StatusNotFound {
				t.Errorf("unmounted %s: got %d", method, rec.Code)
			}
		}
	}
	h := server.New(server.Deps{Conformance: true, KeyRotator: r})
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		rec := rotationRequest(h, method, rotationBody)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "POST" {
			t.Errorf("%s: got %d Allow=%q", method, rec.Code, rec.Header().Get("Allow"))
		}
	}
	if r.calls != 0 {
		t.Errorf("unexpected rotation attempts: %d", r.calls)
	}
}

func TestRotationCapabilities(t *testing.T) {
	deps := server.Deps{Conformance: true, MTLSBaseURL: "https://127.0.0.1:8443", ProviderBaseURLConfigurable: true}
	for _, enabled := range []bool{false, true} {
		want := []any{"mtls", "provider-base-url-configurable", "storage-fault"}
		if enabled {
			deps.KeyRotator = &recordingRotator{}
			want = append(want, "key-rotation")
		}
		want = append(want, "step-up-acr-login", "step-up-protected-resource")
		rec := httptest.NewRecorder()
		server.New(deps).ServeHTTP(rec, httptest.NewRequest("GET", "/conformance/capabilities", nil))
		doc := jsonBody(t, rec)
		if rec.Code != 200 || len(doc) != 3 || doc["interface_version"] != float64(2) || !reflect.DeepEqual(doc["capabilities"], want) {
			t.Errorf("rotation=%t: capabilities = %v, want %v", enabled, doc, want)
		}
	}
}

func TestRotationInvalidRequestNeverRotates(t *testing.T) {
	invalid := []string{
		``, `null`, `[]`, `{}`, `{"grace_seconds":0}`, `{"alg":"RS256"}`,
		`{"alg":null,"grace_seconds":0}`, `{"alg":256,"grace_seconds":0}`,
		`{"alg":"ES256","grace_seconds":0}`, `{"alg":"HS256","grace_seconds":0}`,
		`{"alg":"none","grace_seconds":0}`, `{"ALG":"RS256","grace_seconds":0}`,
		`{"alg":"RS256","Grace_seconds":0}`, `{"alg":"RS256","grace_seconds":0,"extra":true}`,
		`{"alg":"RS256","alg":"RS256","grace_seconds":0}`,
		`{"alg":"RS256","grace_seconds":0,"grace_seconds":1}`,
		`{"alg":"RS256","grace_seconds":0`, `{"alg":"RS256","grace_seconds":0]`,
		rotationBody + ` {}`, rotationBody + `!`, rotationBody + strings.Repeat(" ", 4097-len(rotationBody)),
	}
	for _, value := range []string{`-1`, `-0`, `01`, `31536001`, `18446744073709551616`, `1.0`, `1e2`, `"1"`, `true`, `null`, `[]`, `{}`} {
		invalid = append(invalid, `{"alg":"RS256","grace_seconds":`+value+`}`)
	}
	for _, body := range invalid {
		t.Run(strings.TrimSpace(body), func(t *testing.T) {
			r := &recordingRotator{}
			h := server.New(server.Deps{Conformance: true, KeyRotator: r})
			rec := rotationRequest(h, "POST", body)
			if r.calls != 0 {
				t.Fatalf("invalid request triggered %d rotations", r.calls)
			}
			doc := checkRotationResponse(t, rec, http.StatusBadRequest)
			desc, _ := doc["error_description"].(string)
			if doc["error"] != "invalid_request" || desc == "" {
				t.Errorf("error = %v", doc)
			}
		})
	}
}

func TestRotationSuccess(t *testing.T) {
	for _, tc := range []struct {
		body  string
		grace time.Duration
	}{
		{rotationBody + strings.Repeat(" ", 4096-len(rotationBody)), 0},
		{`{"grace_seconds": 5, "alg": "RS256"}`, 5 * time.Second},
		{`{"alg":"RS256","grace_seconds":31536000}`, 365 * 24 * time.Hour},
	} {
		r := &recordingRotator{}
		h := server.New(server.Deps{Conformance: true, KeyRotator: r})
		doc := checkRotationResponse(t, rotationRequest(h, "POST", tc.body), http.StatusOK)
		if len(doc) != 2 || doc["new_kid"] != "new" || doc["previous_kid"] != "old" {
			t.Fatalf("unexpected key disclosure or incorrect IDs: %v", doc)
		}
		if r.calls != 1 || r.alg != "RS256" || r.grace != tc.grace {
			t.Errorf("want one RS256 rotation with %s grace, got %+v", tc.grace, r)
		}
	}
}

func TestRotationPublishesPreviousKeyOnlyDuringGrace(t *testing.T) {
	e := newHandlerEnv(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := jwt.NewKeySet(key, jwt.WithClock(e.clock))
	if err != nil {
		t.Fatal(err)
	}
	e.deps.Tokens, err = token.New(token.Config{
		Issuer: issuer, Keys: ks, Signer: jwt.NewSigner(ks), Verifier: jwt.NewVerifier(ks),
		Store: e.store, Clock: e.clock, Random: oauth.CryptoRandom{},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.deps.KeyRotator = ks
	e.h = server.New(e.deps)
	checkJWKS := func(want ...string) {
		t.Helper()
		rec := e.get("/.well-known/jwks.json")
		var set jose.JSONWebKeySet
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &set) != nil {
			t.Fatalf("invalid JWKS response (status %d)", rec.Code)
		}
		if len(set.Keys) != len(want) {
			t.Fatalf("JWKS has %d keys, want %v", len(set.Keys), want)
		}
		for _, id := range want {
			if keys := set.Key(id); len(keys) != 1 || !keys[0].IsPublic() {
				t.Fatalf("expected one public key for kid %q", id)
			}
		}
	}
	initial := ks.Kid()
	checkJWKS(initial)
	rec := rotationRequest(e.h, "POST", `{"alg":"RS256","grace_seconds":60}`)
	doc := checkRotationResponse(t, rec, http.StatusOK)
	next, _ := doc["new_kid"].(string)
	if len(doc) != 2 || initial == "" || doc["previous_kid"] != initial || next == "" || next == initial {
		t.Fatal("expected the original kid and a distinct, nonempty new kid")
	}
	e.clock.t = e.clock.t.Add(59 * time.Second)
	checkJWKS(initial, next)
	e.clock.t = e.clock.t.Add(time.Second)
	checkJWKS(next)
}

func TestRotationFailureHidesInternalDetails(t *testing.T) {
	r := &recordingRotator{err: errors.New("writing /private/signing.key failed")}
	h := server.New(server.Deps{Conformance: true, KeyRotator: r})
	rec := rotationRequest(h, "POST", rotationBody)
	doc := checkRotationResponse(t, rec, http.StatusInternalServerError)
	if doc["error"] != "server_error" || strings.Contains(rec.Body.String(), "/private") || len(doc) != 2 {
		t.Errorf("unexpected error response: %v", doc)
	}
}
