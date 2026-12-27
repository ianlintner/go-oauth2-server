package server_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/dpop"
	"github.com/ianlintner/go-oauth2-server/internal/dpop/dpoptest"
	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/mtls/mtlstest"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/server"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

const mtlsDN = `CN=client-mtls,O=Acme\, Inc.`

// mtlsEnv is a tokenEnv plus a real TLS listener that requests-but-does-not-
// require client certificates, with the same handler wrapped as app.Run does.
type mtlsEnv struct {
	*tokenEnv
	ca  *mtlstest.CA
	srv *httptest.Server
	pki struct{ serverPool *x509.CertPool }
}

func newMTLSEnv(t *testing.T) *mtlsEnv {
	t.Helper()
	ca := mtlstest.NewCA(t, "client-ca")
	e := newTokenEnvDeps(t, func(clk oauth.Clock) dpop.ReplayStore { return dpop.NewMemoryReplayStore(clk, 1000) }, func(_ oauth.Clock, d *server.Deps) { d.MTLSBaseURL = "https://127.0.0.1:8443" })
	ctx := context.Background()
	for _, c := range []oauth.Client{
		{ID: "client-mtls", AuthMethod: oauth.MethodTLSClientAuth, TLSClientAuthSubjectDN: mtlsDN, TLSClientCertificateBoundAccessTokens: true,
			GrantTypes: []string{"client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"}, Scopes: []string{"read", "openid"}},
		{ID: "client-mtls-plain", AuthMethod: oauth.MethodTLSClientAuth, TLSClientAuthSubjectDN: `CN=other-client`,
			GrantTypes: []string{"client_credentials"}, Scopes: []string{"read"}},
	} {
		if err := e.store.Clients().Create(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	srvCA := mtlstest.NewCA(t, "server-ca")
	tlsCfg, err := mtlsServerConfig(t, srvCA, ca)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(server.WithClientCertificate(e.h, ca.Pool()))
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	m := &mtlsEnv{tokenEnv: e, ca: ca, srv: srv}
	m.pki.serverPool = srvCA.Pool()
	return m
}

func mtlsServerConfig(t *testing.T, srvCA, clientCA *mtlstest.CA) (*tls.Config, error) {
	dir := t.TempDir()
	cert, key := mtlstest.WriteKeyPair(t, dir, srvCA.Server(t))
	return mtls.ServerConfig(cert, key, clientCA.Pool())
}

// do sends req to the mTLS listener presenting cert (nil: no certificate).
func (m *mtlsEnv) do(t *testing.T, req *http.Request, cert *tls.Certificate) (*http.Response, string, error) {
	t.Helper()
	cfg := &tls.Config{RootCAs: m.pki.serverPool, MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	defer c.CloseIdleConnections()
	req.URL.Scheme, req.URL.Host = "https", strings.TrimPrefix(m.srv.URL, "https://")
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b), nil
}

func (m *mtlsEnv) post(t *testing.T, path, form string, cert *tls.Certificate, hdr ...[2]string) (*http.Response, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "https://x"+path, strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, h := range hdr {
		req.Header.Set(h[0], h[1])
	}
	resp, body, err := m.do(t, req, cert)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(body), &out)
	return resp, out
}

func (m *mtlsEnv) clientCert(t *testing.T, name pkix.Name) tls.Certificate {
	return m.ca.Client(t, name).TLS
}

func goodName() pkix.Name {
	return pkix.Name{CommonName: "client-mtls", Organization: []string{"Acme, Inc."}}
}

func ccMTLS(client string) string {
	return url.Values{"grant_type": {"client_credentials"}, "client_id": {client}, "scope": {"read"}}.Encode()
}

func thumb(c tls.Certificate) string { return mtls.Thumbprint(c.Leaf) }

func TestTLSClientAuthIssuesCertificateBoundToken(t *testing.T) {
	m := newMTLSEnv(t)
	cert := m.clientCert(t, goodName())
	resp, body := m.post(t, "/oauth/token", ccMTLS("client-mtls"), &cert)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d %v", resp.StatusCode, body)
	}
	if body["token_type"] != "Bearer" {
		t.Fatalf("token_type = %v, want Bearer", body["token_type"])
	}
	cnf, _ := jwtPayload(t, body["access_token"].(string))["cnf"].(map[string]any)
	if len(cnf) != 1 || cnf["x5t#S256"] != thumb(cert) {
		t.Fatalf("cnf = %v, want x5t#S256 %q", cnf, thumb(cert))
	}
}

func TestTLSClientAuthWithoutBoundFlagIssuesPlainToken(t *testing.T) {
	m := newMTLSEnv(t)
	cert := m.clientCert(t, pkix.Name{CommonName: "other-client"})
	resp, body := m.post(t, "/oauth/token", ccMTLS("client-mtls-plain"), &cert)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d %v", resp.StatusCode, body)
	}
	if _, bound := jwtPayload(t, body["access_token"].(string))["cnf"]; bound {
		t.Fatal("token of a client without the bound flag must carry no cnf")
	}
}

func TestTLSClientAuthRejections(t *testing.T) {
	m := newMTLSEnv(t)
	goodCert := m.clientCert(t, goodName())
	wrongDN := m.clientCert(t, pkix.Name{CommonName: "client-mtls", Organization: []string{"Evil"}})
	prefixOnly := m.clientCert(t, pkix.Name{CommonName: "client-mtls"})
	otherClientCert := m.clientCert(t, pkix.Name{CommonName: "other-client"})

	cases := []struct {
		name   string
		client string
		cert   *tls.Certificate
	}{
		{"no certificate", "client-mtls", nil},
		{"wrong DN", "client-mtls", &wrongDN},
		{"DN is only a prefix", "client-mtls", &prefixOnly},
		{"certificate of a different registration", "client-mtls", &otherClientCert},
		{"good certificate, other client id", "client-mtls-plain", &goodCert},
		{"unknown client", "nobody", &goodCert},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := m.post(t, "/oauth/token", ccMTLS(tc.client), tc.cert)
			if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
				t.Fatalf("status = %d %v, want 401 invalid_client", resp.StatusCode, body)
			}
			if d, _ := body["error_description"].(string); strings.Contains(strings.ToLower(d), "dn") || strings.Contains(strings.ToLower(d), "subject") {
				t.Fatalf("description %q discloses the reason", d)
			}
		})
	}

	t.Run("certificate from an untrusted CA fails the handshake", func(t *testing.T) {
		rogue := mtlstest.NewCA(t, "rogue").Client(t, goodName()).TLS
		// GetClientCertificate forces the client to send the certificate even
		// though it is not signed by a CA the server advertises.
		cfg := &tls.Config{RootCAs: m.pki.serverPool, MinVersion: tls.VersionTLS12,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &rogue, nil }}
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
		defer c.CloseIdleConnections()
		resp, err := c.Post(m.srv.URL+"/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(ccMTLS("client-mtls")))
		if err == nil {
			resp.Body.Close()
			t.Fatalf("a certificate from an untrusted CA was accepted (status %d)", resp.StatusCode)
		}
	})

	t.Run("second credential alongside the certificate", func(t *testing.T) {
		resp, body := m.post(t, "/oauth/token", ccMTLS("client-mtls")+"&client_secret=x", &goodCert)
		if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_request" {
			t.Fatalf("status = %d %v", resp.StatusCode, body)
		}
	})

	t.Run("basic auth cannot stand in for the certificate", func(t *testing.T) {
		resp, body := m.post(t, "/oauth/token", "grant_type=client_credentials", &goodCert, [2]string{"Authorization", "Basic Y2xpZW50LW10bHM6eA=="})
		if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
			t.Fatalf("status = %d %v", resp.StatusCode, body)
		}
	})
}

func TestTLSClientAuthOverPlainHTTPFailsAndIgnoresForwardedCertHeaders(t *testing.T) {
	m := newMTLSEnv(t)
	cert := m.clientCert(t, goodName())
	pemCert := string(pemOf(cert))
	rec := m.postForm("/oauth/token", ccMTLS("client-mtls"),
		header("X-Forwarded-Client-Cert", "Cert="+url.QueryEscape(pemCert)),
		header("X-SSL-Client-Cert", url.QueryEscape(pemCert)),
		header("X-Client-Cert", url.QueryEscape(pemCert)),
		header("X-SSL-Client-DN", mtlsDN))
	if rec.Code != http.StatusUnauthorized || jsonBody(t, rec)["error"] != "invalid_client" {
		t.Fatalf("status = %d %q, want 401 invalid_client", rec.Code, rec.Body.String())
	}
}

func TestCertificateBoundClientRefusesDPoP(t *testing.T) {
	m := newMTLSEnv(t)
	cert := m.clientCert(t, goodName())
	k := dpoptest.NewKey(t)
	resp, body := m.post(t, "/oauth/token", ccMTLS("client-mtls"), &cert,
		[2]string{"DPoP", k.Proof(t, m.spec("POST", tokenEndpoint))})
	if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("status = %d %v, want 400 invalid_request (never both jkt and x5t#S256)", resp.StatusCode, body)
	}
}

// userToken issues a user-delegated openid token bound to cert.
func (m *mtlsEnv) userToken(t *testing.T, bound *tls.Certificate) string {
	t.Helper()
	p := token.IssueParams{ClientID: "client-mtls", Subject: "user-1", Scope: "openid", Audience: []string{issuer}, UserDelegated: true}
	if bound != nil {
		p.X5tS256 = thumb(*bound)
	}
	at, err := m.tokens.Issue(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return at.Value
}

func (m *mtlsEnv) userinfo(t *testing.T, tok string, cert *tls.Certificate, scheme string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "https://x/oauth/userinfo", nil)
	req.Header.Set("Authorization", scheme+" "+tok)
	resp, body, err := m.do(t, req, cert)
	if err != nil {
		t.Fatalf("userinfo: %v", err)
	}
	return resp, body
}

func TestUserinfoCertificateBoundToken(t *testing.T) {
	m := newMTLSEnv(t)
	bound := m.clientCert(t, goodName())
	other := m.clientCert(t, goodName()) // valid, same DN, different key: different thumbprint
	tok := m.userToken(t, &bound)

	t.Run("matching certificate", func(t *testing.T) {
		resp, body := m.userinfo(t, tok, &bound, "Bearer")
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "user-1") {
			t.Fatalf("status = %d %q", resp.StatusCode, body)
		}
	})
	for name, c := range map[string]*tls.Certificate{"different certificate": &other, "no certificate": nil} {
		t.Run(name, func(t *testing.T) {
			resp, body := m.userinfo(t, tok, c, "Bearer")
			if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "invalid_token") {
				t.Fatalf("status = %d %q, want 401 invalid_token", resp.StatusCode, body)
			}
			if wa := resp.Header.Get("WWW-Authenticate"); !strings.Contains(wa, `error="invalid_token"`) {
				t.Fatalf("WWW-Authenticate = %q", wa)
			}
		})
	}
	t.Run("DPoP scheme never accepts a certificate-bound token", func(t *testing.T) {
		resp, body := m.userinfo(t, tok, &bound, "DPoP")
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "invalid_token") {
			t.Fatalf("status = %d %q", resp.StatusCode, body)
		}
	})
	t.Run("plain HTTP listener", func(t *testing.T) {
		rec := m.get("/oauth/userinfo", header("Authorization", "Bearer "+tok),
			header("X-SSL-Client-Cert", "forged"), header("X-Forwarded-Client-Cert", "forged"))
		if rec.Code != http.StatusUnauthorized || jsonBody(t, rec)["error"] != "invalid_token" {
			t.Fatalf("status = %d %q, want 401 invalid_token", rec.Code, rec.Body.String())
		}
	})
}

func TestUserinfoDPoPBoundTokenIsNotUpgradedByACertificate(t *testing.T) {
	m := newMTLSEnv(t)
	cert := m.clientCert(t, goodName())
	k := dpoptest.NewKey(t)
	tok := m.dpopUserToken(t, k)
	resp, body := m.userinfo(t, tok, &cert, "Bearer")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "invalid_token") {
		t.Fatalf("status = %d %q, want 401 invalid_token", resp.StatusCode, body)
	}
}

func TestUserinfoUnboundTokenStillWorksOverMTLS(t *testing.T) {
	m := newMTLSEnv(t)
	cert := m.clientCert(t, goodName())
	resp, body := m.userinfo(t, m.userToken(t, nil), &cert, "Bearer")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d %q", resp.StatusCode, body)
	}
}

func TestIntrospectionReportsCertificateBinding(t *testing.T) {
	m := newMTLSEnv(t)
	cert := m.clientCert(t, goodName())
	tok := m.userToken(t, &cert)
	resp, body := m.post(t, "/oauth/introspect", url.Values{"token": {tok}, "client_id": {"client-mtls"}}.Encode(), &cert)
	if resp.StatusCode != http.StatusOK || body["active"] != true {
		t.Fatalf("status = %d %v", resp.StatusCode, body)
	}
	cnf, _ := body["cnf"].(map[string]any)
	if len(cnf) != 1 || cnf["x5t#S256"] != thumb(cert) {
		t.Fatalf("cnf = %v", cnf)
	}
	if body["token_type"] != "Bearer" {
		t.Fatalf("token_type = %v", body["token_type"])
	}

	// No certificate: the caller is not authenticated.
	resp, body = m.post(t, "/oauth/introspect", url.Values{"token": {tok}, "client_id": {"client-mtls"}}.Encode(), nil)
	if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("no cert: status = %d %v", resp.StatusCode, body)
	}
	// Revocation authenticates the same way.
	resp, body = m.post(t, "/oauth/revoke", url.Values{"token": {tok}, "client_id": {"client-mtls"}}.Encode(), nil)
	if resp.StatusCode != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("revoke no cert: status = %d %v", resp.StatusCode, body)
	}
}

func TestTokenExchangeRequiresTheBoundCertificate(t *testing.T) {
	m := newMTLSEnv(t)
	cert := m.clientCert(t, goodName())
	tok := m.userToken(t, &cert)
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "client_id": {"client-mtls"},
		"subject_token": {tok}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
	}.Encode()
	// Same cert: allowed, and the new token stays bound.
	resp, body := m.post(t, "/oauth/token", form, &cert)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("exchange with the bound cert: %d %v", resp.StatusCode, body)
	}
	cnf, _ := jwtPayload(t, body["access_token"].(string))["cnf"].(map[string]any)
	if cnf["x5t#S256"] != thumb(cert) {
		t.Fatalf("exchanged token cnf = %v", cnf)
	}
	// A different (valid, matching-DN) certificate presents the stolen token.
	other := m.clientCert(t, goodName())
	resp, body = m.post(t, "/oauth/token", form, &other)
	if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Fatalf("exchange with another cert: %d %v, want 400 invalid_request", resp.StatusCode, body)
	}
}

func TestMetadataAdvertisesMTLSOnlyWhenEnabled(t *testing.T) {
	on := newMTLSEnv(t)
	off := newTokenEnv(t)
	for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"} {
		doc := jsonBody(t, on.get(path))
		if doc["tls_client_certificate_bound_access_tokens"] != true {
			t.Errorf("%s on: tls_client_certificate_bound_access_tokens = %v", path, doc["tls_client_certificate_bound_access_tokens"])
		}
		for _, k := range []string{"token_endpoint_auth_methods_supported", "introspection_endpoint_auth_methods_supported", "revocation_endpoint_auth_methods_supported"} {
			if !containsAny(doc[k], "tls_client_auth") {
				t.Errorf("%s on: %s = %v lacks tls_client_auth", path, k, doc[k])
			}
		}
		if containsAny(doc["token_endpoint_auth_methods_supported"], "self_signed_tls_client_auth") {
			t.Error("self_signed_tls_client_auth must not be advertised")
		}

		doc = jsonBody(t, off.get(path))
		if _, ok := doc["tls_client_certificate_bound_access_tokens"]; ok {
			t.Errorf("%s off: tls_client_certificate_bound_access_tokens advertised", path)
		}
		for _, k := range []string{"token_endpoint_auth_methods_supported", "introspection_endpoint_auth_methods_supported", "revocation_endpoint_auth_methods_supported"} {
			if containsAny(doc[k], "tls_client_auth") {
				t.Errorf("%s off: %s advertises tls_client_auth", path, k)
			}
		}
	}
}

func containsAny(v any, want string) bool {
	list, _ := v.([]any)
	for _, x := range list {
		if x == want {
			return true
		}
	}
	return false
}

func TestConformanceCapabilities(t *testing.T) {
	on := newMTLSEnv(t)
	doc := jsonBody(t, on.get("/conformance/capabilities"))
	if doc["interface_version"] != float64(2) {
		t.Fatalf("doc = %v", doc)
	}
	caps, _ := doc["capabilities"].([]any)
	want := []any{"mtls", "storage-fault", "step-up-acr-login", "step-up-protected-resource"}
	if !reflect.DeepEqual(caps, want) {
		t.Fatalf("capabilities = %v", caps)
	}
	if m, _ := doc["mtls"].(map[string]any); m["base_url"] != "https://127.0.0.1:8443" {
		t.Fatalf("mtls = %v", doc["mtls"])
	}

	off := newTokenEnv(t) // conformance mode, no mTLS listener
	doc = jsonBody(t, off.get("/conformance/capabilities"))
	if caps := doc["capabilities"]; !reflect.DeepEqual(caps, want[1:]) {
		t.Fatalf("capabilities without listener = %v", caps)
	}
	if _, ok := doc["mtls"]; ok {
		t.Fatalf("mtls advertised without listener: %v", doc)
	}

	prod := on.withoutLogin() // conformance mode off: the path must not exist
	if rec := prod.get("/conformance/capabilities"); rec.Code != http.StatusNotFound {
		t.Fatalf("status with conformance mode off = %d, want 404", rec.Code)
	}
}
