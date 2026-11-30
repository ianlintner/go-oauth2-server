package conformance_test

import (
	"context"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/conformance"
	"github.com/ianlintner/go-oauth2-server/internal/mtls/mtlstest"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

func indent(pem string) string {
	return "    " + strings.ReplaceAll(strings.TrimSpace(pem), "\n", "\n    ") + "\n"
}

func mtlsSeed(t *testing.T, clientExtra string) string {
	ca := mtlstest.NewCA(t, "seed-ca")
	return `issuer: https://localhost:8443
mtls:
  client_ca: |
` + indent(string(ca.PEM)) + `clients:
  - client_id: client-mtls
    token_endpoint_auth_method: tls_client_auth
    tls_client_auth_subject_dn: 'CN=client-mtls,O=Acme\, Inc.'
    tls_client_certificate_bound_access_tokens: true
    redirect_uris: [https://client.example/cb]
    grant_types: [client_credentials]
` + clientExtra + `users:
  - username: alice
    password: test-only-password
`
}

func TestSeedAppliesMTLSClient(t *testing.T) {
	seed, err := conformance.LoadSeed(writeSeed(t, mtlsSeed(t, "")))
	if err != nil {
		t.Fatalf("LoadSeed: %v", err)
	}
	if seed.MTLS == nil || !strings.HasPrefix(seed.MTLS.ClientCA, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("mtls = %+v", seed.MTLS)
	}
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := conformance.Apply(context.Background(), st, oauth.CryptoRandom{}, seed); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	c, err := st.Clients().Get(context.Background(), "client-mtls")
	if err != nil {
		t.Fatal(err)
	}
	if c.AuthMethod != oauth.MethodTLSClientAuth || c.TLSClientAuthSubjectDN != `CN=client-mtls,O=Acme\, Inc.` || !c.TLSClientCertificateBoundAccessTokens || c.SecretHash != "" {
		t.Fatalf("client = %+v", c)
	}
}

func TestSeedRejectsBadMTLS(t *testing.T) {
	good := mtlsSeed(t, "")
	cases := map[string]string{
		"private key in ca":   strings.Replace(good, "-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE-----\n    PRIVATE KEY", 1),
		"ca not pem":          strings.Replace(good, "client_ca: |", "client_ca: |\n    garbage\n  x: |", 1),
		"missing dn":          strings.Replace(good, `    tls_client_auth_subject_dn: 'CN=client-mtls,O=Acme\, Inc.'`+"\n", "", 1),
		"malformed dn":        strings.Replace(good, `'CN=client-mtls,O=Acme\, Inc.'`, `'not a dn'`, 1),
		"secret with mtls":    strings.Replace(good, "    redirect_uris", "    client_secret: x\n    redirect_uris", 1),
		"dn on other method":  strings.Replace(good, "tls_client_auth\n", "client_secret_basic\n    client_secret: s\n", 1),
		"unknown mtls member": strings.Replace(good, "mtls:\n", "mtls:\n  other: 1\n", 1),
	}
	for name, body := range cases {
		if _, err := conformance.LoadSeed(writeSeed(t, body)); err == nil {
			t.Errorf("%s: LoadSeed accepted", name)
		}
	}
}
