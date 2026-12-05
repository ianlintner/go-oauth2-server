package conformance_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

// Owned synthetic copy of the pinned contract's examples/seed-logout.yaml
// shape: no fixture is vendored from the contract repository.
const logoutSeedShape = `
issuer: http://localhost:8080
clients:
  - client_id: client-logout
    client_secret: test-only-logout-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: ["https://client.example/callback"]
    grant_types: [authorization_code]
    scopes: [openid]
    post_logout_redirect_uris: ["https://client.example/logged-out"]
    backchannel_logout_uri: http://127.0.0.1:8099/backchannel-logout
    backchannel_logout_session_required: true
    frontchannel_logout_uri: http://127.0.0.1:8099/frontchannel-logout
    frontchannel_logout_session_required: true
  - client_id: idle
    client_secret: test-only-idle-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: ["https://idle.example/callback"]
    backchannel_logout_uri: http://127.0.0.1:8099/backchannel-logout-idle
    frontchannel_logout_uri: http://127.0.0.1:8099/frontchannel-logout-idle
users:
  - username: alice
    password: test-only-password
    auto_approve_clients: [client-logout, idle]
`

func TestLoadLogoutSeedShape(t *testing.T) {
	seed, err := conformance.LoadSeed(writeSeed(t, logoutSeedShape))
	if err != nil {
		t.Fatalf("LoadSeed: %v", err)
	}
	c := seed.Clients[0]
	if len(c.PostLogoutRedirectURIs) != 1 || c.PostLogoutRedirectURIs[0] != "https://client.example/logged-out" {
		t.Fatalf("post_logout_redirect_uris = %v", c.PostLogoutRedirectURIs)
	}
	if c.BackchannelLogoutURI != "http://127.0.0.1:8099/backchannel-logout" || !c.BackchannelLogoutSessionRequired ||
		c.FrontchannelLogoutURI != "http://127.0.0.1:8099/frontchannel-logout" || !c.FrontchannelLogoutSessionRequired {
		t.Fatalf("logout metadata = %+v", c)
	}
	if seed.Clients[1].FrontchannelLogoutSessionRequired || seed.Clients[1].BackchannelLogoutSessionRequired {
		t.Fatal("unset session-required flags must default false")
	}
}

func TestApplyLogoutMetadataToStore(t *testing.T) {
	seed, err := conformance.LoadSeed(writeSeed(t, logoutSeedShape))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := conformance.Apply(context.Background(), st, oauth.CryptoRandom{}, seed); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	got, err := st.Clients().Get(context.Background(), "client-logout")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.PostLogoutRedirectURIs) != 1 || !got.FrontchannelLogoutSessionRequired || !got.BackchannelLogoutSessionRequired ||
		got.FrontchannelLogoutURI == "" || got.BackchannelLogoutURI == "" {
		t.Fatalf("stored client = %+v", got)
	}
}

func TestLoadSeedRejectsInvalidLogoutMetadata(t *testing.T) {
	const base = "issuer: http://localhost:8080\nusers:\n  - {username: u, password: p}\nclients:\n  - client_id: c\n    client_secret: s\n    token_endpoint_auth_method: client_secret_basic\n    redirect_uris: [https://c.example/cb]\n"
	cases := map[string]string{
		"fragment post logout":         "    post_logout_redirect_uris: ['https://c.example/out#frag']\n",
		"relative front":               "    frontchannel_logout_uri: '/fc'\n",
		"non-http back":                "    backchannel_logout_uri: 'ftp://c.example/bc'\n",
		"session required without uri": "    backchannel_logout_session_required: true\n",
		"too many post logout":         "    post_logout_redirect_uris: ['https://c.example/1','https://c.example/2','https://c.example/3','https://c.example/4','https://c.example/5','https://c.example/6','https://c.example/7','https://c.example/8','https://c.example/9','https://c.example/10','https://c.example/11']\n",
	}
	// Positive control: the same base with valid logout metadata must load,
	// otherwise these cases only prove that the YAML itself is malformed.
	if _, err := conformance.LoadSeed(writeSeed(t, base+"    post_logout_redirect_uris: ['https://c.example/out']\n")); err != nil {
		t.Fatalf("valid logout metadata rejected: %v", err)
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := conformance.LoadSeed(writeSeed(t, base+extra)); err == nil {
				t.Fatal("invalid logout metadata accepted")
			} else if !strings.Contains(err.Error(), "logout metadata") {
				t.Fatalf("error did not come from logout validation: %v", err)
			}
		})
	}
}
