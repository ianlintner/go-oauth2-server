package oauth_test

import (
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// Logout metadata is validated in one place so the seed loader, RFC 7591
// registration and the storage adapters all enforce the same wire rules.
func TestValidateLogoutMetadata(t *testing.T) {
	ok := oauth.Client{
		PostLogoutRedirectURIs:            []string{"https://client.example/logged-out", "http://127.0.0.1:8099/out"},
		FrontchannelLogoutURI:             "https://client.example/fc",
		FrontchannelLogoutSessionRequired: true,
		BackchannelLogoutURI:              "http://127.0.0.1:8099/bc",
		BackchannelLogoutSessionRequired:  true,
	}
	if err := oauth.ValidateLogoutMetadata(ok); err != nil {
		t.Fatalf("valid metadata rejected: %v", err)
	}

	long := strings.Repeat("a", 2049)
	cases := map[string]oauth.Client{
		"relative post logout": {PostLogoutRedirectURIs: []string{"/out"}},
		"fragment post logout": {PostLogoutRedirectURIs: []string{"https://c.example/out#f"}},
		"non-http post logout": {PostLogoutRedirectURIs: []string{"javascript:alert(1)"}},
		"empty post logout":    {PostLogoutRedirectURIs: []string{""}},
		"too many":             {PostLogoutRedirectURIs: []string{"https://c.example/1", "https://c.example/2", "https://c.example/3", "https://c.example/4", "https://c.example/5", "https://c.example/6", "https://c.example/7", "https://c.example/8", "https://c.example/9", "https://c.example/10", "https://c.example/11"}},
		"too long":             {PostLogoutRedirectURIs: []string{"https://c.example/" + long}},
		"fragment front":       {FrontchannelLogoutURI: "https://c.example/fc#x"},
		"scheme front":         {FrontchannelLogoutURI: "ftp://c.example/fc"},
		"empty host front":     {FrontchannelLogoutURI: "https:///fc"},
		"empty hostname front": {FrontchannelLogoutURI: "https://:443/fc"},
		"port only host front": {FrontchannelLogoutURI: "https://:443/out"},
		"port only host back":  {BackchannelLogoutURI: "http://:8080/bc"},
		"too long front":       {FrontchannelLogoutURI: "https://c.example/" + long},
		"fragment back":        {BackchannelLogoutURI: "https://c.example/bc#x"},
		"scheme back":          {BackchannelLogoutURI: "custom://c.example/bc"},
		"empty back":           {FrontchannelLogoutSessionRequired: true, BackchannelLogoutURI: ""},
		"empty front":          {BackchannelLogoutSessionRequired: true, FrontchannelLogoutURI: ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if err := oauth.ValidateLogoutMetadata(c); err == nil {
				t.Fatal("invalid logout metadata accepted")
			}
		})
	}
	if err := oauth.ValidateLogoutMetadata(oauth.Client{}); err != nil {
		t.Fatalf("empty metadata must be allowed: %v", err)
	}
}
