package authcode_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
)

func TestRegisterLogoutMetadataEchoAndPersist(t *testing.T) {
	e := newEnv(t)
	req := authcode.RegistrationRequest{
		RedirectURIs:                      []string{"https://client.example/dyn"},
		TokenEndpointAuthMethod:           "client_secret_basic",
		PostLogoutRedirectURIs:            []string{"https://client.example/logged-out"},
		FrontchannelLogoutURI:             "https://client.example/fc",
		FrontchannelLogoutSessionRequired: true,
		BackchannelLogoutURI:              "http://127.0.0.1:8099/bc",
		BackchannelLogoutSessionRequired:  true,
	}
	resp, err := e.svc.Register(context.Background(), req, allowedScopes)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if len(resp.PostLogoutRedirectURIs) != 1 || resp.PostLogoutRedirectURIs[0] != req.PostLogoutRedirectURIs[0] ||
		resp.FrontchannelLogoutURI != req.FrontchannelLogoutURI || !resp.FrontchannelLogoutSessionRequired ||
		resp.BackchannelLogoutURI != req.BackchannelLogoutURI || !resp.BackchannelLogoutSessionRequired {
		t.Fatalf("response metadata = %+v", resp)
	}
	c, err := e.store.Clients().Get(context.Background(), resp.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.PostLogoutRedirectURIs) != 1 || c.FrontchannelLogoutURI != req.FrontchannelLogoutURI ||
		!c.BackchannelLogoutSessionRequired {
		t.Fatalf("stored metadata = %+v", c)
	}
}

func TestRegisterRejectsInvalidLogoutMetadata(t *testing.T) {
	long := strings.Repeat("a", 3000)
	cases := map[string]authcode.RegistrationRequest{
		"relative post logout":         {PostLogoutRedirectURIs: []string{"/out"}},
		"fragment post logout":         {PostLogoutRedirectURIs: []string{"https://c.example/out#f"}},
		"ftp front":                    {FrontchannelLogoutURI: "ftp://c.example/fc"},
		"fragment back":                {BackchannelLogoutURI: "https://c.example/bc#f"},
		"too long":                     {BackchannelLogoutURI: "https://c.example/" + long},
		"session required without uri": {FrontchannelLogoutSessionRequired: true},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			req := authcode.RegistrationRequest{
				RedirectURIs:            []string{"https://client.example/dyn"},
				TokenEndpointAuthMethod: "client_secret_basic",
			}
			req.PostLogoutRedirectURIs = extra.PostLogoutRedirectURIs
			req.FrontchannelLogoutURI = extra.FrontchannelLogoutURI
			req.FrontchannelLogoutSessionRequired = extra.FrontchannelLogoutSessionRequired
			req.BackchannelLogoutURI = extra.BackchannelLogoutURI
			req.BackchannelLogoutSessionRequired = extra.BackchannelLogoutSessionRequired
			if _, err := e.svc.Register(context.Background(), req, allowedScopes); err == nil {
				t.Fatal("invalid logout metadata accepted")
			}
		})
	}
}
