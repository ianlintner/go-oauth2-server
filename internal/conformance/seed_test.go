package conformance_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

// contractExample mirrors examples/seed.yaml of the pinned contract.
const contractExample = `
issuer: http://localhost:8080
clients:
  - client_id: client-a
    client_secret: test-only-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: [https://client.example/callback]
    grant_types: [authorization_code, refresh_token]
  - client_id: spa
    public: true
    token_endpoint_auth_method: none
    redirect_uris: [http://127.0.0.1/cb]
users:
  - username: alice
    password: test-only-password
    auto_approve_clients: [client-a]
signingKeys:
  - kid: k1
    alg: RS256
`

func writeSeed(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "seed.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadParsesContractExample(t *testing.T) {
	seed, err := conformance.LoadSeed(writeSeed(t, contractExample))
	if err != nil {
		t.Fatalf("LoadSeed: %v", err)
	}
	if seed.Issuer != "http://localhost:8080" || len(seed.Clients) != 2 || len(seed.Users) != 1 || len(seed.SigningKeys) != 1 {
		t.Fatalf("seed = %+v", seed)
	}
	if seed.Users[0].AutoApproveClients[0] != "client-a" {
		t.Fatalf("auto approve = %v", seed.Users[0].AutoApproveClients)
	}
}

// Seed v1 fields are additive: absent seed_version defaults to 1. ACR levels
// and structurally valid protected_resources are parsed, not ignored; genuinely
// unknown keys must still fail closed under KnownFields(true).
func TestSeedV1ForwardCompatibility(t *testing.T) {
	const base = `issuer: http://localhost:8080
clients:
  - client_id: c
    public: true
    token_endpoint_auth_method: none
    redirect_uris: [https://c/cb]
users:
  - username: u
    password: p
`
	for name, body := range map[string]string{
		"absent seed_version": base,
		"explicit v1":         "seed_version: 1\n" + base,
		"acr_levels":          base + "    acr_levels: [urn:example:loa:2]\n",
		"protected_resources": base + "protected_resources:\n  - resource: https://resource.example/resource1\n    scopes: [read]\n    allowed_clients: [c]\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := conformance.LoadSeed(writeSeed(t, body)); err != nil {
				t.Fatalf("LoadSeed: %v", err)
			}
		})
	}
}

func TestSeedVersionRejectsUnsupportedValues(t *testing.T) {
	const base = `clients:
  - client_id: c
    public: true
    token_endpoint_auth_method: none
    redirect_uris: [https://c/cb]
users:
  - username: u
    password: p
`
	for _, value := range []string{"0", "-1", "2"} {
		t.Run(value, func(t *testing.T) {
			body := "issuer: http://localhost:8080\nseed_version: " + value + "\n" + base
			_, err := conformance.LoadSeed(writeSeed(t, body))
			if err == nil || !strings.Contains(err.Error(), "seed_version") {
				t.Fatalf("err = %v, want an error naming seed_version", err)
			}
		})
	}
}

func TestSeedV1FieldsFailClosedOnWrongShape(t *testing.T) {
	const base = `issuer: http://localhost:8080
clients:
  - client_id: c
    public: true
    token_endpoint_auth_method: none
    redirect_uris: [https://c/cb]
users:
  - username: u
    password: p
`
	for name, extra := range map[string]string{
		"protected resources scalar": "protected_resources: https://resource.example\n",
		"protected resources map":    "protected_resources: {identifier: urn:example:api}\n",
		"acr levels scalar":          "    acr_levels: urn:example:loa:2\n",
		"acr levels map":             "    acr_levels: {level: 2}\n",
		"acr levels number item":     "    acr_levels: [123]\n",
		"acr levels bool item":       "    acr_levels: [true]\n",
		"acr levels null item":       "    acr_levels: [null]\n",
		"unknown user key":           "    acr_values: urn:example:loa:2\n",
	} {
		t.Run(name, func(t *testing.T) {
			body := base
			if strings.HasPrefix(extra, "    ") {
				body += extra
			} else {
				body = "issuer: http://localhost:8080\n" + extra + strings.TrimPrefix(base, "issuer: http://localhost:8080\n")
			}
			if _, err := conformance.LoadSeed(writeSeed(t, body)); err == nil {
				t.Fatal("LoadSeed accepted an invalid seed")
			}
		})
	}
}

// D-SEED-2: unknown *top-level* seed sections are ignored with a single
// warning naming them, and must not fail startup; recognised sections stay
// fail-closed, so an unknown key nested inside them still aborts.
func TestSeedIgnoresUnknownTopLevelSections(t *testing.T) {
	var warnings []string
	var warnCalls int
	orig := conformance.WarnFunc()
	conformance.SetWarnFunc(func(msg string, args ...any) {
		warnCalls++
		for _, a := range args {
			if v, ok := a.(string); ok && (strings.Contains(v, "alg-agility") || strings.Contains(v, "future_v2")) {
				warnings = append(warnings, v)
			}
		}
	})
	defer func() { conformance.SetWarnFunc(orig) }()

	body := `issuer: http://localhost:8080
alg-agility: {key_rotation: true}
future_v2: 1
clients:
  - client_id: c
    public: true
    token_endpoint_auth_method: none
    redirect_uris: [https://c/cb]
users:
  - username: u
    password: p
`
	seed, err := conformance.LoadSeed(writeSeed(t, body))
	if err != nil {
		t.Fatalf("LoadSeed should ignore unknown top-level sections: %v", err)
	}
	if len(seed.Clients) != 1 || len(seed.Users) != 1 {
		t.Fatalf("recognised sections not applied: %+v", seed)
	}
	joined := strings.Join(warnings, "|")
	if !strings.Contains(joined, "alg-agility") || !strings.Contains(joined, "future_v2") {
		t.Fatalf("warning did not name both ignored sections: %v", warnings)
	}
	// D-SEED-2 requires exactly ONE warning naming the ignored sections, not one
	// per section.
	if warnCalls != 1 {
		t.Fatalf("warning fired %d times, want exactly once", warnCalls)
	}

	// Positive control: an unknown key *inside* a recognised section still
	// fails closed, unaffected by the top-level relaxation.
	bad := `issuer: http://localhost:8080
clients:
  - client_id: c
    public: true
    token_endpoint_auth_method: none
    redirect_uris: [https://c/cb]
    bogus: 1
users:
  - username: u
    password: p
`
	if _, err := conformance.LoadSeed(writeSeed(t, bad)); err == nil {
		t.Fatal("unknown nested key was not rejected")
	}
}

// When the pinned contract is checked out at .contract (as CI does), its real
// examples/seed.yaml must load: this is the seed the harness copies verbatim.
func TestLoadSeedFromPinnedContract(t *testing.T) {
	path := filepath.Join(repoRootForSeedTest(t), ".contract", "examples", "seed.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("pinned contract not checked out: %v", err)
	}
	seed, err := conformance.LoadSeed(path)
	if err != nil {
		t.Fatalf("pinned examples/seed.yaml: %v", err)
	}
	if seed.SeedVersion == nil || *seed.SeedVersion != 1 {
		t.Fatalf("seed_version = %v, want 1", seed.SeedVersion)
	}
	if len(seed.ProtectedResources) == 0 {
		t.Fatal("pinned seed's protected_resources were not parsed")
	}
	if len(seed.Users) == 0 || len(seed.Users[0].ACRLevels) == 0 {
		t.Fatal("pinned seed's users[].acr_levels were not parsed")
	}
}

func repoRootForSeedTest(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "..", "..")
}

func TestLoadSeedAcceptsJSON(t *testing.T) {
	body := `{"issuer":"http://localhost:8080","clients":[{"client_id":"c","redirect_uris":["https://c/cb"],"client_secret":"s","token_endpoint_auth_method":"client_secret_post"}],"users":[{"username":"u","password":"p"}]}`
	if _, err := conformance.LoadSeed(writeSeed(t, body)); err != nil {
		t.Fatalf("LoadSeed(json): %v", err)
	}
}

// Every case is a seed the contract's schema rejects; loading must abort, never
// apply a partial seed or fall back to defaults.
func TestLoadSeedRejectsSchemaViolations(t *testing.T) {
	const okUsers = "users:\n  - {username: u, password: p}\n"
	const okIssuer = "issuer: http://localhost:8080\n"
	tests := map[string]string{
		"missing issuer":        "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\n" + okUsers,
		"non-http issuer":       "issuer: ftp://x\nclients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\n" + okUsers,
		"missing clients":       okIssuer + okUsers,
		"empty clients":         okIssuer + "clients: []\n" + okUsers,
		"missing users":         okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\n",
		"empty users":           okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\nusers: []\n",
		"unknown client key":    okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb], bogus: 1}\n" + okUsers,
		"empty client id":       okIssuer + "clients:\n  - {client_id: '', redirect_uris: [https://c/cb]}\n" + okUsers,
		"no redirect uris":      okIssuer + "clients:\n  - {client_id: c, redirect_uris: []}\n" + okUsers,
		"empty redirect uri":    okIssuer + "clients:\n  - {client_id: c, redirect_uris: ['']}\n" + okUsers,
		"public with secret":    okIssuer + "clients:\n  - {client_id: c, public: true, client_secret: s, token_endpoint_auth_method: none, redirect_uris: [https://c/cb]}\n" + okUsers,
		"public wrong method":   okIssuer + "clients:\n  - {client_id: c, public: true, token_endpoint_auth_method: client_secret_basic, redirect_uris: [https://c/cb]}\n" + okUsers,
		"basic without secret":  okIssuer + "clients:\n  - {client_id: c, token_endpoint_auth_method: client_secret_basic, redirect_uris: [https://c/cb]}\n" + okUsers,
		"post without secret":   okIssuer + "clients:\n  - {client_id: c, token_endpoint_auth_method: client_secret_post, redirect_uris: [https://c/cb]}\n" + okUsers,
		"bad auth method":       okIssuer + "clients:\n  - {client_id: c, token_endpoint_auth_method: private_key_jwt, redirect_uris: [https://c/cb]}\n" + okUsers,
		"bad grant type":        okIssuer + "clients:\n  - {client_id: c, grant_types: [implicit], redirect_uris: [https://c/cb]}\n" + okUsers,
		"user missing password": okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\nusers:\n  - {username: u}\n",
		"user empty password":   okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\nusers:\n  - {username: u, password: ''}\n",
		"bad key alg":           okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\n" + okUsers + "signingKeys:\n  - {kid: k, alg: none}\n",
		"key missing kid":       okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\n" + okUsers + "signingKeys:\n  - {alg: RS256}\n",
		"duplicate client id":   okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\n  - {client_id: c, redirect_uris: [https://c/cb]}\n" + okUsers,
		"duplicate username":    okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\nusers:\n  - {username: u, password: p}\n  - {username: u, password: q}\n",
		"unknown auto-approve":  okIssuer + "clients:\n  - {client_id: c, redirect_uris: [https://c/cb]}\nusers:\n  - {username: u, password: p, auto_approve_clients: [ghost]}\n",
		"not yaml":              "{{{",
		"empty file":            "",
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := conformance.LoadSeed(writeSeed(t, body)); err == nil {
				t.Fatal("LoadSeed accepted an invalid seed")
			}
		})
	}
}

func TestLoadSeedRejectsMultiDocument(t *testing.T) {
	valid := `issuer: http://localhost:8080
clients:
  - {client_id: c, public: true, token_endpoint_auth_method: none, redirect_uris: [https://c/cb]}
users:
  - {username: u, password: p}
`
	for name, suffix := range map[string]string{
		"second document":  "\n---\nissuer: http://evil.example\n",
		"malformed second": "\n---\n[1,2\n",
		"empty second":     "\n---\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := conformance.LoadSeed(writeSeed(t, valid+suffix))
			if err == nil {
				t.Fatal("LoadSeed accepted a multi-document seed")
			}
			if !strings.Contains(err.Error(), "exactly one document") {
				t.Fatalf("err = %v, want exactly-one-document message", err)
			}
		})
	}
}

func TestLoadSeedMissingFileFails(t *testing.T) {
	if _, err := conformance.LoadSeed(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Fatal("missing seed file accepted")
	}
}

func TestApplyStoresHashedCredentialsAndVerbatimURIs(t *testing.T) {
	seed, err := conformance.LoadSeed(writeSeed(t, contractExample))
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

	c, err := st.Clients().Get(context.Background(), "client-a")
	if err != nil {
		t.Fatal(err)
	}
	if c.SecretHash == "test-only-secret" || strings.Contains(c.SecretHash, "test-only-secret") {
		t.Fatal("client secret stored in plaintext")
	}
	if ok, err := secret.Verify(c.SecretHash, "test-only-secret"); err != nil || !ok {
		t.Fatalf("seeded secret does not verify: %v %v", ok, err)
	}
	if c.AuthMethod != "client_secret_basic" || len(c.RedirectURIs) != 1 || c.RedirectURIs[0] != "https://client.example/callback" {
		t.Fatalf("client = %+v", c)
	}

	pub, err := st.Clients().Get(context.Background(), "spa")
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Public || pub.SecretHash != "" || pub.AuthMethod != "none" {
		t.Fatalf("public client = %+v", pub)
	}

	u, err := st.Users().GetByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(u.PasswordHash, "test-only-password") {
		t.Fatal("user password stored in plaintext")
	}
	if ok, _ := secret.Verify(u.PasswordHash, "test-only-password"); !ok {
		t.Fatal("seeded password does not verify")
	}
}

func TestApplyIsAllOrNothing(t *testing.T) {
	// A conflict midway (client already present) must leave no seeded rows.
	seed, err := conformance.LoadSeed(writeSeed(t, contractExample))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.Clients().Create(ctx, oauth.Client{ID: "spa", AuthMethod: "none", Public: true, RedirectURIs: []string{"https://x/cb"}}); err != nil {
		t.Fatal(err)
	}
	if err := conformance.Apply(ctx, st, oauth.CryptoRandom{}, seed); err == nil {
		t.Fatal("Apply succeeded despite a conflicting client")
	}
	if _, err := st.Clients().Get(ctx, "client-a"); err != oauth.ErrNotFound {
		t.Fatalf("client-a after failed Apply: %v, want ErrNotFound", err)
	}
	if _, err := st.Users().GetByUsername(ctx, "alice"); err != oauth.ErrNotFound {
		t.Fatalf("alice after failed Apply: %v, want ErrNotFound", err)
	}
}

// A client that seeds no scopes must be given the reference default scope so
// the token-lifecycle scenarios that request `openid`/`read` resolve, matching
// the Rust reference DEFAULT_CLIENT_SCOPE. A client that seeds its own scopes
// keeps them verbatim.
func TestApplyDefaultsEmptyClientScopes(t *testing.T) {
	seed, err := conformance.LoadSeed(writeSeed(t, contractExample))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	if err := conformance.Apply(ctx, st, oauth.CryptoRandom{}, seed); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	c, err := st.Clients().Get(ctx, "client-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Scopes; len(got) != 2 || got[0] != "openid" || got[1] != "read" {
		t.Fatalf("scopes = %v, want [openid read]", got)
	}
}

// A client that seeds its own scopes keeps them verbatim, untouched by the
// default.
func TestApplyKeepsExplicitClientScopes(t *testing.T) {
	const seedBody = `
issuer: http://localhost:8080
clients:
  - client_id: scoped
    client_secret: s
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: [https://c/cb]
    scopes: [photos, offline_access]
users:
  - username: u
    password: p
`
	seed, err := conformance.LoadSeed(writeSeed(t, seedBody))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	if err := conformance.Apply(ctx, st, oauth.CryptoRandom{}, seed); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	c, err := st.Clients().Get(ctx, "scoped")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Scopes; len(got) != 2 || got[0] != "photos" || got[1] != "offline_access" {
		t.Fatalf("scopes = %v, want [photos offline_access] verbatim", got)
	}
}

func TestSeedRejectsUnsafeRedirectScheme(t *testing.T) {
	body := "issuer: http://localhost:8080\nclients:\n  - {client_id: c, public: true, token_endpoint_auth_method: none, redirect_uris: ['javascript:alert(1)']}\nusers:\n  - {username: u, password: p}\n"
	_, err := conformance.LoadSeed(writeSeed(t, body))
	if err == nil || !strings.Contains(err.Error(), "redirect_uris") {
		t.Fatalf("err = %v, want an error naming redirect_uris", err)
	}
	if strings.Contains(err.Error(), "javascript") {
		t.Fatalf("error must not echo the URI value: %v", err)
	}
}

func TestSeededAutoApprovalIsHonoured(t *testing.T) {
	seed, err := conformance.LoadSeed(writeSeed(t, contractExample))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := conformance.Apply(ctx, st, oauth.CryptoRandom{}, seed); err != nil {
		t.Fatal(err)
	}
	u, err := st.Users().GetByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	a, err := st.Approvals().Get(ctx, u.ID, "client-a")
	if err != nil {
		t.Fatalf("seeded auto_approve_clients entry has no approval row: %v", err)
	}
	if !a.Covers("openid read") || a.Covers("write") {
		t.Fatalf("seeded scopes = %v, want the client's default openid read", a.Scopes)
	}
	// Only the listed client is approved: no row means no approval.
	if _, err := st.Approvals().Get(ctx, u.ID, "spa"); !errors.Is(err, oauth.ErrNotFound) {
		t.Fatalf("unlisted client has an approval: %v", err)
	}
}

func TestSeededApprovalIsLimitedToUserScopes(t *testing.T) {
	const body = `
issuer: http://localhost:8080
clients:
  - client_id: c1
    public: true
    token_endpoint_auth_method: none
    redirect_uris: [https://client.example/cb]
    scopes: [openid, read, write]
users:
  - username: limited
    password: test-only-password
    scopes: [read]
    auto_approve_clients: [c1]
`
	seed, err := conformance.LoadSeed(writeSeed(t, body))
	if err != nil {
		t.Fatal(err)
	}
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := conformance.Apply(ctx, st, oauth.CryptoRandom{}, seed); err != nil {
		t.Fatal(err)
	}
	u, _ := st.Users().GetByUsername(ctx, "limited")
	a, err := st.Approvals().Get(ctx, u.ID, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Covers("read") || a.Covers("write") || a.Covers("openid") {
		t.Fatalf("seeded scopes = %v, want only read", a.Scopes)
	}
}

func TestLoadAndApplyClientSecretJWTSeed(t *testing.T) {
	body := `
issuer: http://localhost:8080
clients:
  - client_id: jwt-client
    client_secret: test-only-hmac-secret
    token_endpoint_auth_method: client_secret_jwt
    redirect_uris: [https://client.example/callback]
users:
  - username: alice
    password: test-only-password
`
	seed, err := conformance.LoadSeed(writeSeed(t, body))
	if err != nil {
		t.Fatalf("LoadSeed: %v", err)
	}
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := conformance.Apply(context.Background(), st, oauth.CryptoRandom{}, seed); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	c, err := st.Clients().Get(context.Background(), "jwt-client")
	if err != nil {
		t.Fatal(err)
	}
	if c.AuthMethod != "client_secret_jwt" || c.ClientSecretJWT != "test-only-hmac-secret" {
		t.Fatalf("client = %+v", c)
	}
}

// RFC 9728 §3.1: only absolute http(s) identifiers with a non-empty path and
// no query or fragment can carry a path-insertion key. Fail closed on every
// malformed resource and ambiguous identity at seed load.
func TestProtectedResourcesStrictValidation(t *testing.T) {
	const base = `issuer: http://localhost:8080
clients:
  - {client_id: c, public: true, token_endpoint_auth_method: none, redirect_uris: [https://c/cb]}
users:
  - {username: u, password: p}
`
	good := func(entry string) string { return base + "protected_resources:\n" + entry }
	tests := map[string]string{
		"valid":           good("  - {resource: https://r.example/resource1, scopes: [read], allowed_clients: [c]}\n"),
		"empty arrays":    good("  - {resource: https://r.example/resource1, scopes: [], allowed_clients: []}\n"),
		"fragment":        good("  - {resource: https://r.example/a#f, scopes: [read], allowed_clients: [c]}\n"),
		"query":           good("  - {resource: https://r.example/a?q=1, scopes: [read], allowed_clients: [c]}\n"),
		"relative":        good("  - {resource: /a, scopes: [read], allowed_clients: [c]}\n"),
		"root only":       good("  - {resource: https://r.example/, scopes: [read], allowed_clients: [c]}\n"),
		"blank scope":     good("  - {resource: https://r.example/a, scopes: [\"\"], allowed_clients: [c]}\n"),
		"duplicate URI":   good("  - {resource: https://r.example/a, scopes: [read], allowed_clients: [c]}\n  - {resource: https://r.example/a, scopes: [write], allowed_clients: [c]}\n"),
		"colliding paths": good("  - {resource: https://r.example/a, scopes: [read], allowed_clients: [c]}\n  - {resource: https://other.example/a, scopes: [write], allowed_clients: [c]}\n"),
		"unknown key":     good("  - {resource: https://r.example/a, scopes: [read], allowed_clients: [c], bogus: 1}\n"),
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			seed, err := conformance.LoadSeed(writeSeed(t, body))
			if name == "valid" || name == "empty arrays" {
				if err != nil {
					t.Fatalf("LoadSeed: %v", err)
				}
				pr := seed.ProtectedResources
				wantScopes := 1
				if name == "empty arrays" {
					wantScopes = 0
				}
				if len(pr) != 1 || pr[0].Resource != "https://r.example/resource1" ||
					len(pr[0].Scopes) != wantScopes || len(pr[0].AllowedClients) != wantScopes {
					t.Fatalf("parsed = %+v", pr)
				}
				return
			}
			if err == nil {
				t.Fatal("LoadSeed accepted an invalid seed")
			}
		})
	}
}

// ACR values are deduplicated in first-seen order across users, for Slice 4a
// to publish later; loading them must not leak into discovery yet.
func TestSeedACRValuesUnion(t *testing.T) {
	body := `issuer: http://localhost:8080
clients:
  - {client_id: c, public: true, token_endpoint_auth_method: none, redirect_uris: [https://c/cb]}
users:
  - {username: u, password: p, acr_levels: [urn:a, urn:b, urn:a]}
  - {username: v, password: p, acr_levels: [urn:b, urn:c]}
`
	seed, err := conformance.LoadSeed(writeSeed(t, body))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"urn:a", "urn:b", "urn:c"}
	if got := seed.ACRValuesSupported(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ACRValuesSupported = %v, want %v", got, want)
	}
}
