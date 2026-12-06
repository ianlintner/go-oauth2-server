package server_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

func basicAuthHeader(id, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))
}

func reqJSON7592(t *testing.T, e *handlerEnv, method, target, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func register7592(t *testing.T, e *handlerEnv, body string) map[string]any {
	t.Helper()
	rec := e.postJSON("/connect/register", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d %s", rec.Code, rec.Body.String())
	}
	return decode(t, rec)
}

func TestRFC7592RegistrationTokenAndURI(t *testing.T) {
	e := newExtEnv(t, true)
	m := register7592(t, e, `{"redirect_uris":["https://client.example/dyn"],"client_name":"dyn","token_endpoint_auth_method":"client_secret_basic","grant_types":["authorization_code"],"post_logout_redirect_uris":["https://client.example/out"],"backchannel_logout_uri":"https://client.example/bc"}`)
	for _, k := range []string{"registration_access_token", "registration_client_uri", "client_secret"} {
		if v, ok := m[k].(string); !ok || v == "" {
			t.Fatalf("registration response %s = %v", k, m[k])
		}
	}
	wantURI := issuer + "/connect/register/" + m["client_id"].(string)
	if m["registration_client_uri"] != wantURI {
		t.Fatalf("registration_client_uri = %v, want %s", m["registration_client_uri"], wantURI)
	}
	// Only the digest of the registration token is stored.
	c, err := e.store.Clients().Get(context.Background(), m["client_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if c.RegistrationTokenHash == "" || strings.Contains(c.RegistrationTokenHash, m["registration_access_token"].(string)) {
		t.Fatalf("stored registration token hash %q leaks the token", c.RegistrationTokenHash)
	}
}

func TestRFC7592Read(t *testing.T) {
	e := newExtEnv(t, true)
	m := register7592(t, e, `{"redirect_uris":["https://client.example/dyn"],"client_name":"dyn","post_logout_redirect_uris":["https://client.example/out"],"backchannel_logout_uri":"https://client.example/bc","backchannel_logout_session_required":true}`)
	id, tok := m["client_id"].(string), m["registration_access_token"].(string)
	rec := reqJSON7592(t, e, http.MethodGet, "/connect/register/"+id, tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("read = %d %s", rec.Code, rec.Body.String())
	}
	got := decode(t, rec)
	if got["client_id"] != id || got["client_name"] != "dyn" {
		t.Fatalf("read body = %v", got)
	}
	// RFC 7592 §3 permits omitting client_secret from management responses.
	// This server stores only the secret's hash, so it cannot repeat the
	// original value; it never rotates it on a read either.
	if got["client_secret"] != nil {
		t.Fatalf("read must not invent a client_secret: %v", got["client_secret"])
	}
	// RFC 7592 §3 requires the management URI and the token in every client
	// information response. The token is echoed, never reissued.
	if got["registration_access_token"] != tok || got["registration_client_uri"] != issuer+"/connect/register/"+id {
		t.Fatalf("management credentials in read = %v", got)
	}

	for _, tc := range []struct {
		name, token string
	}{
		{"missing", ""},
		{"wrong", "wrong"},
		{"other client's token", "not-a-valid-token"},
	} {
		rec := reqJSON7592(t, e, http.MethodGet, "/connect/register/"+id, tc.token, "")
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Errorf("%s: read = %d %q, challenge %q", tc.name, rec.Code, rec.Body.String(), rec.Header().Get("WWW-Authenticate"))
		}
	}
	// A seeded/static client has no registration token and is not manageable.
	rec = reqJSON7592(t, e, http.MethodGet, "/connect/register/client-a", tok, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("static client read = %d, want 401", rec.Code)
	}
}

func TestRFC7592TokenOfOtherClientIsRejected(t *testing.T) {
	e := newExtEnv(t, true)
	a := register7592(t, e, `{"redirect_uris":["https://client.example/a"]}`)
	b := register7592(t, e, `{"redirect_uris":["https://client.example/b"]}`)
	idB := b["client_id"].(string)
	tokA := a["registration_access_token"].(string)
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		body := ""
		if method == http.MethodPut {
			body = `{"redirect_uris":["https://client.example/b"]}`
		}
		rec := reqJSON7592(t, e, method, "/connect/register/"+idB, tokA, body)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Errorf("%s with A's token on B = %d %s, challenge %q", method, rec.Code, rec.Body.String(), rec.Header().Get("WWW-Authenticate"))
		}
	}
	// B is still readable with its own token.
	rec := reqJSON7592(t, e, http.MethodGet, "/connect/register/"+idB, b["registration_access_token"].(string), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("B read after cross-client attempt = %d", rec.Code)
	}
}

func TestRFC7592Update(t *testing.T) {
	e := newExtEnv(t, true)
	body := `{"redirect_uris":["https://client.example/dyn"],"client_name":"dyn","token_endpoint_auth_method":"client_secret_basic","grant_types":["authorization_code"],"scope":"read"}`
	m := register7592(t, e, body)
	id, tok, secret := m["client_id"].(string), m["registration_access_token"].(string), m["client_secret"].(string)

	// Mismatching body client_id and path is invalid_request.
	rec := reqJSON7592(t, e, http.MethodPut, "/connect/register/"+id, tok, `{"client_id":"someone-else","redirect_uris":["https://client.example/dyn"]}`)
	wantErrBody(t, rec, http.StatusBadRequest, "invalid_request")

	// A body client_secret is ignored, never written over the stored secret,
	// and full replacement applies to the remaining metadata including
	// ticket-1 logout fields.
	updated := `{"client_id":"` + id + `","client_secret":"attacker-chosen","redirect_uris":["https://client.example/new"],"client_name":"renamed","token_endpoint_auth_method":"client_secret_basic","grant_types":["authorization_code"],"scope":"openid","post_logout_redirect_uris":["https://client.example/out"],"frontchannel_logout_uri":"https://client.example/fc","backchannel_logout_uri":"https://client.example/bc","backchannel_logout_session_required":true}`
	rec = reqJSON7592(t, e, http.MethodPut, "/connect/register/"+id, tok, updated)
	if rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["client_name"] != "renamed" || got["scope"] != "openid" {
		t.Fatalf("updated metadata = %v", got)
	}
	if got["frontchannel_logout_uri"] != "https://client.example/fc" || got["backchannel_logout_session_required"] != true {
		t.Fatalf("logout metadata lost on update: %v", got)
	}
	if _, err := e.deps.Service.AuthenticateClient(context.Background(), basicAuthHeader(id, secret), oauth.Params{}); err != nil {
		t.Fatalf("original secret no longer authenticates: %v", err)
	}
	if _, err := e.deps.Service.AuthenticateClient(context.Background(), basicAuthHeader(id, "attacker-chosen"), oauth.Params{}); err == nil {
		t.Fatal("attacker-chosen client_secret was accepted")
	}
	// A rejected update leaves the stored metadata unchanged.
	rec = reqJSON7592(t, e, http.MethodPut, "/connect/register/"+id, tok, `{"redirect_uris":["not a uri"]}`)
	wantErrBody(t, rec, http.StatusBadRequest, "invalid_redirect_uri")
	rec = reqJSON7592(t, e, http.MethodGet, "/connect/register/"+id, tok, "")
	if decode(t, rec)["client_name"] != "renamed" {
		t.Fatalf("rejected update changed the stored metadata: %s", rec.Body.String())
	}
}

func TestRFC7592Delete(t *testing.T) {
	e := newExtEnv(t, true)
	m := register7592(t, e, `{"redirect_uris":["https://client.example/dyn"]}`)
	id, tok := m["client_id"].(string), m["registration_access_token"].(string)
	// Issue records for tokens belonging to the client; the delete must
	// revoke them along with the registration.
	ctx := context.Background()
	at := oauth.AccessToken{JTI: "at-dyn-delete", ClientID: id, ExpiresAt: time.Now().Add(time.Hour)}
	if err := e.store.AccessTokens().Create(ctx, at); err != nil {
		t.Fatal(err)
	}
	rt := oauth.RefreshToken{TokenHash: "rt-dyn-delete", FamilyID: "fam-dyn-delete", ClientID: id, ExpiresAt: time.Now().Add(time.Hour)}
	if err := e.store.RefreshTokens().Create(ctx, rt); err != nil {
		t.Fatal(err)
	}
	rec := reqJSON7592(t, e, http.MethodDelete, "/connect/register/"+id, "wrong", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("delete with bad token = %d", rec.Code)
	}
	rec = reqJSON7592(t, e, http.MethodDelete, "/connect/register/"+id, tok, "")
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("delete = %d %q, want 204 with empty body", rec.Code, rec.Body.String())
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		rec = reqJSON7592(t, e, method, "/connect/register/"+id, tok, `{"redirect_uris":["https://client.example/dyn"]}`)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Fatalf("%s after delete = %d %s", method, rec.Code, rec.Body.String())
		}
	}
	if _, err := e.store.Clients().Get(context.Background(), id); err == nil {
		t.Fatal("deleted client is still in the store")
	}
	gotAT, err := e.store.AccessTokens().GetByJTI(ctx, at.JTI)
	if err != nil {
		t.Fatal(err)
	}
	if gotAT.RevokedAt.IsZero() {
		t.Fatalf("access token survived client deletion: %+v", gotAT)
	}
	if _, err := e.store.RefreshTokens().Rotate(ctx, rt.TokenHash, time.Now()); err == nil {
		t.Fatal("refresh token survived client deletion")
	}
}

func TestRFC7592DisabledRegistrationHasNoManagementRoutes(t *testing.T) {
	e := newExtEnv(t, false)
	rec := reqJSON7592(t, e, http.MethodGet, "/connect/register/dyn-1", "token", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET management with registration disabled = %d, want 404", rec.Code)
	}
}
