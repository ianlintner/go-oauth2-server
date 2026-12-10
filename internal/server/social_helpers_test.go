package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/social"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

// fakeProvider is an httptest identity provider: it issues deterministic
// tokens for code "valid-code" and returns a synthetic userinfo document.
func fakeProvider(t *testing.T) (*httptest.Server, *social.Endpoints) {
	t.Helper()
	var ep social.Endpoints
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/authorize":
			w.WriteHeader(http.StatusFound)
		case "/token":
			if r.Method != http.MethodPost {
				t.Errorf("token method = %s", r.Method)
			}
			_ = r.ParseForm()
			if r.Form.Get("code") != "valid-code" {
				writeSocialJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
				return
			}
			writeSocialJSON(w, http.StatusOK, map[string]string{"access_token": "fake-access-token", "token_type": "Bearer"})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer fake-access-token" {
				writeSocialJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
				return
			}
			writeSocialJSON(w, http.StatusOK, map[string]string{"sub": "google-user-1", "email": "social@example.com", "name": "Social User"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	ep = social.Endpoints{Authorize: s.URL + "/authorize", Token: s.URL + "/token", Userinfo: s.URL + "/userinfo"}
	return s, &ep
}

func writeSocialJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

type socialFixture struct {
	handler         http.Handler
	reg             *social.Registry
	sessions        *session.Manager
	users           oauth.UserRepository
	defaultReturnTo string
}

func newSocialFixture(t *testing.T, conformance bool) *socialFixture {
	return newSocialFixtureWithReturnTo(t, conformance, "")
}

func newSocialFixtureWithReturnTo(t *testing.T, conformance bool, defaultReturnTo string) *socialFixture {
	t.Helper()
	_, ep := fakeProvider(t)
	getenv := func(k string) string {
		switch k {
		case "OAUTH2_GOOGLE_CLIENT_ID":
			return "conformance-dummy-client"
		case "OAUTH2_GOOGLE_CLIENT_SECRET":
			return "conformance-dummy-secret"
		}
		return ""
	}
	reg := social.NewRegistry(getenv)
	reg.SetEndpoints("google", *ep)
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clk := &hClock{t: time.Unix(1_700_000_000, 0).UTC()}
	sess, err := session.New([]byte("0123456789abcdef0123456789abcdef"), clk, false, st.Sessions())
	if err != nil {
		t.Fatal(err)
	}
	h := server.New(server.Deps{
		Social: reg, Sessions: sess, Users: st.Users(), Issuer: issuer,
		SocialStateKey: []byte("0123456789abcdef0123456789abcdef"), SocialHTTPClient: social.NewHTTPClient(time.Second),
		Conformance: conformance, SocialDefaultReturnTo: defaultReturnTo,
	})
	return &socialFixture{handler: h, reg: reg, sessions: sess, users: st.Users(), defaultReturnTo: defaultReturnTo}
}

func (f *socialFixture) get(path, accept, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func (f *socialFixture) login(t *testing.T) (state, cookie string) {
	t.Helper()
	rec := f.get("/auth/login/google", "", "")
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state = loc.Query().Get("state")
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || state == "" {
		t.Fatalf("login lacks cookie/state: %v %s", cookies, loc)
	}
	return state, cookies[0].Name + "=" + cookies[0].Value
}

func jsonError(rec *httptest.ResponseRecorder) string {
	var b struct{ Error string }
	if json.Unmarshal(rec.Body.Bytes(), &b) != nil {
		return strings.TrimSpace(rec.Body.String())
	}
	return b.Error
}

var _ = context.Background
