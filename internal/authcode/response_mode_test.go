package authcode_test

import (
	"context"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// ParseResponseMode normalizes the closed RFC 9207 set: "" and "query" become
// "query"; "fragment" and "form_post" pass through; anything else is
// invalid_request ("unsupported response_mode").
func TestParseResponseMode(t *testing.T) {
	for _, tc := range []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{"", "query", true},
		{"query", "query", true},
		{"fragment", "fragment", true},
		{"form_post", "form_post", true},
		{"web_message", "", false},
		{"jwt", "", false},
		{"QUERY", "", false},
		{"form post", "", false},
	} {
		t.Run(tc.raw+"_or_empty", func(t *testing.T) {
			got, err := authcode.ParseResponseMode(tc.raw)
			if tc.wantOK {
				if err != nil || got != tc.want {
					t.Fatalf("ParseResponseMode(%q) = %q, %v; want %q, nil", tc.raw, got, err, tc.want)
				}
				return
			}
			if err == nil || got != "" {
				t.Fatalf("ParseResponseMode(%q) = %q, %v; want \"\", invalid_request", tc.raw, got, err)
			}
			oe := wantCode(t, err, oauth.CodeInvalidRequest)
			if oe.Description != "unsupported response_mode" {
				t.Fatalf("description = %q, want %q", oe.Description, "unsupported response_mode")
			}
		})
	}
}

// A response_mode claim whose value is not a string is refused as
// invalid_request_object before ParseResponseMode is ever reached, for every
// JSON non-string type: number, object, array, bool and null.
func TestJARNonStringResponseModeRejected(t *testing.T) {
	e := newJAREnv(t, nil)
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		value any
	}{
		{"number", float64(42)},
		{"object", map[string]any{"x": "y"}},
		{"array", []any{"query"}},
		{"bool", true},
		{"null", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := e.jarClaims(jarClient)
			c["response_mode"] = tc.value
			obj := e.signed(t, c)
			_, err := e.svc.RequestObjectParams(ctx, params(t, "client_id", jarClient, "request", obj))
			oe := wantCode(t, err, oauth.CodeInvalidRequestObject)
			if oe.Description != "request object claim response_mode must be a string" {
				t.Fatalf("description = %q", oe.Description)
			}
		})
	}
}

// A string response_mode claim inside a request object flows through
// ParseResponseMode: a supported value is carried onto the request, an unknown
// string value is invalid_request.
func TestJARStringResponseModeCarriedAndValidated(t *testing.T) {
	e := newJAREnv(t, nil)
	for _, tc := range []struct {
		raw    string
		want   string
		wantOK bool
	}{
		{"fragment", "fragment", true},
		{"form_post", "form_post", true},
		{"web_message", "", false},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			c := e.jarClaims(jarClient)
			c["response_mode"] = tc.raw
			req, err := e.resolve(t, jarClient, e.signed(t, c))
			if tc.wantOK {
				if err != nil || req.ResponseMode != tc.want {
					t.Fatalf("resolve = %+v, %v; want mode %q", req, err, tc.want)
				}
				return
			}
			wantCode(t, err, oauth.CodeInvalidRequest)
		})
	}
}
