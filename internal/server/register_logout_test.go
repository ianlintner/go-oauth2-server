package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRegistrationHTTPLogoutMetadata(t *testing.T) {
	e := newExtEnv(t, true)
	body := `{"redirect_uris":["https://client.example/dyn"],"token_endpoint_auth_method":"client_secret_basic","post_logout_redirect_uris":["https://client.example/logged-out"],"frontchannel_logout_uri":"https://client.example/fc","frontchannel_logout_session_required":true,"backchannel_logout_uri":"http://127.0.0.1:8099/bc","backchannel_logout_session_required":true}`
	r := httptest.NewRequest(http.MethodPost, "/connect/register", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d %s", rec.Code, rec.Body.String())
	}
	b := decode(t, rec)
	arr, ok := b["post_logout_redirect_uris"].([]any)
	if !ok || len(arr) != 1 || arr[0] != "https://client.example/logged-out" {
		t.Fatalf("post_logout_redirect_uris = %v", b["post_logout_redirect_uris"])
	}
	if b["frontchannel_logout_uri"] != "https://client.example/fc" || b["frontchannel_logout_session_required"] != true ||
		b["backchannel_logout_uri"] != "http://127.0.0.1:8099/bc" || b["backchannel_logout_session_required"] != true {
		t.Fatalf("logout metadata response = %v", b)
	}
}

func TestRegistrationHTTPRejectsLogoutMetadata(t *testing.T) {
	e := newExtEnv(t, true)
	cases := []string{
		`{"redirect_uris":["https://c.example/cb"],"post_logout_redirect_uris":["https://c.example/out#f"]}`,
		`{"redirect_uris":["https://c.example/cb"],"frontchannel_logout_uri":"/fc"}`,
		`{"redirect_uris":["https://c.example/cb"],"backchannel_logout_uri":"ftp://c.example/bc"}`,
		`{"redirect_uris":["https://c.example/cb"],"frontchannel_logout_session_required":true}`,
	}
	for _, body := range cases {
		r := httptest.NewRequest(http.MethodPost, "/connect/register", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("register = %d %s for %s", rec.Code, rec.Body.String(), body)
		}
	}
}
