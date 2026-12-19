package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/server"
)

func TestProviderBaseURLCapabilityAdvertisement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active bool
		want   []string
	}{
		{"inactive", false, []string{"storage-fault", "step-up-acr-login", "step-up-protected-resource"}},
		{"active", true, []string{"provider-base-url-configurable", "storage-fault", "step-up-acr-login", "step-up-protected-resource"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := server.New(server.Deps{
				Conformance:                 true,
				Ping:                        func(context.Context) error { return nil },
				ProviderBaseURLConfigurable: tc.active,
			})
			req := httptest.NewRequest(http.MethodGet, "/conformance/capabilities", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			doc := jsonBody(t, rec)
			caps, _ := doc["capabilities"].([]any)
			if len(caps) != len(tc.want) {
				t.Fatalf("capabilities = %v, want %v", caps, tc.want)
			}
			for i := range caps {
				if caps[i] != tc.want[i] {
					t.Fatalf("capabilities = %v, want %v", caps, tc.want)
				}
			}
			// Outside conformance the advertisement is not mounted at all.
			off := server.New(server.Deps{ProviderBaseURLConfigurable: tc.active})
			rec = httptest.NewRecorder()
			off.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/conformance/capabilities", strings.NewReader("")))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("capabilities outside conformance = %d, want 404", rec.Code)
			}
		})
	}
}
