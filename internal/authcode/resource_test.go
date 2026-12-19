package authcode

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

type resourceClock struct{ t time.Time }

func (c resourceClock) Now() time.Time { return c.t }

func testService(t *testing.T, cfg Config) *Service {
	t.Helper()
	if cfg.Store == nil {
		st, err := sqlite.Open(sqlite.MemoryDSN)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		cfg.Store = st
	}
	if cfg.Clock == nil {
		cfg.Clock = resourceClock{time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	}
	if cfg.Random == nil {
		cfg.Random = oauth.CryptoRandom{}
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantInvalidTarget(t *testing.T, err error) {
	t.Helper()
	var oe *oauth.Error
	if !errors.As(err, &oe) || oe.Code != oauth.CodeInvalidTarget {
		t.Fatalf("err = %v, want invalid_target", err)
	}
}

func TestValidateResourcesDefaultAndDeduplication(t *testing.T) {
	s := testService(t, Config{Issuer: "https://issuer.example/"})
	c := oauth.Client{ID: "c", Resources: []string{"https://a.example/"}}
	got, err := s.validateResources(c, nil)
	if err != nil || !reflect.DeepEqual(got, []string{"https://issuer.example/"}) {
		t.Fatalf("default = %q, %v", got, err)
	}
	got, err = s.validateResources(c, []string{"https://a.example/", "https://a.example/"})
	if err != nil || !reflect.DeepEqual(got, []string{"https://a.example/"}) {
		t.Fatalf("dedup = %q, %v", got, err)
	}
}

func TestValidateResourcesRejectsBadURIsAndTooMany(t *testing.T) {
	s := testService(t, Config{Issuer: "https://issuer.example/", ConformanceMode: true})
	c := oauth.Client{ID: "c"}
	for _, bad := range []string{"relative/path", "https://a.example/#frag", "https://a.example/x#y", "://nope"} {
		_, err := s.validateResources(c, []string{bad})
		wantInvalidTarget(t, err)
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = "https://a.example/r" + string(rune('a'+i))
	}
	_, err := s.validateResources(c, many)
	wantInvalidTarget(t, err)
}

func TestValidateResourcesB4Policy(t *testing.T) {
	issuer, ext := "https://issuer.example/", "https://api.example/"
	acl := []conformance.ProtectedResource{{Resource: ext, AllowedClients: conformance.StrictStringList{"allowed"}}}
	prod := testService(t, Config{Issuer: issuer, ProtectedResources: acl})
	conf := testService(t, Config{Issuer: issuer, ConformanceMode: true, ProtectedResources: acl})

	_, err := prod.validateResources(oauth.Client{ID: "c"}, []string{ext})
	wantInvalidTarget(t, err) // production fail-closed (B4)
	got, err := conf.validateResources(oauth.Client{ID: "allowed"}, []string{ext})
	if err != nil || !reflect.DeepEqual(got, []string{ext}) {
		t.Fatalf("conformance external = %q, %v", got, err)
	}
	// Matching registry ACL applies in both modes, including conformance;
	// the issuer has no matching entry and stays open to every client.
	_, err = conf.validateResources(oauth.Client{ID: "other"}, []string{ext})
	wantInvalidTarget(t, err)
	// Explicit non-empty client Resources allow-list still applies in conformance.
	_, err = conf.validateResources(oauth.Client{ID: "allowed", Resources: []string{"https://other.example/"}}, []string{ext})
	wantInvalidTarget(t, err)
	if _, err := conf.validateResources(oauth.Client{ID: "other"}, []string{issuer}); err != nil {
		t.Fatal(err) // issuer is allowed without a matching entry
	}
	if _, err := conf.validateResources(oauth.Client{ID: "allowed"}, []string{ext, issuer}); err != nil {
		t.Fatal(err)
	}
}

func TestBoundAudienceNarrowing(t *testing.T) {
	s := testService(t, Config{Issuer: "https://issuer.example/", ConformanceMode: true})
	c := oauth.Client{ID: "c"}
	bound := []string{"https://a.example/", "https://b.example/"}
	got, err := s.boundAudience(c, bound, []string{"https://a.example/"})
	if err != nil || !reflect.DeepEqual(got, []string{"https://a.example/"}) {
		t.Fatalf("narrowing = %q, %v", got, err)
	}
	got, err = s.boundAudience(c, bound, nil)
	if err != nil || !reflect.DeepEqual(got, bound) {
		t.Fatalf("inherit = %q, %v", got, err)
	}
	_, err = s.boundAudience(c, []string{"https://a.example/"}, []string{"https://a.example/", "https://b.example/"})
	wantInvalidTarget(t, err) // widening
	_, err = s.boundAudience(c, []string{"https://a.example/"}, []string{"https://c.example/"})
	wantInvalidTarget(t, err) // different resource
	got, err = s.boundAudience(c, nil, []string{"https://a.example/"})
	if err != nil || !reflect.DeepEqual(got, []string{"https://a.example/"}) {
		t.Fatalf("legacy bound = %q, %v", got, err)
	}
}
