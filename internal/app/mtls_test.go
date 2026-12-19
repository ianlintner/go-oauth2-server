package app_test

import (
	"context"
	"crypto/tls"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/app"
	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/mtls/mtlstest"
)

type mtlsFixture struct {
	env        map[string]string
	clientCA   *mtlstest.CA
	serverCA   *mtlstest.CA
	mtlsLn     net.Listener
	plainBase  string
	mtlsBase   string
	stop       func() error
	clientCert tls.Certificate
}

func indentPEM(b []byte) string {
	return "    " + strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", "\n    ") + "\n"
}

// bootMTLS starts the app with the native mTLS listener. seedCA/fileCA choose
// where the trust anchor comes from.
func bootMTLS(t *testing.T, seedCA, fileCA bool) (*mtlsFixture, error) {
	t.Helper()
	f := &mtlsFixture{env: devEnv(t), clientCA: mtlstest.NewCA(t, "client-ca"), serverCA: mtlstest.NewCA(t, "server-ca")}
	dir := t.TempDir()
	seed := "issuer: http://localhost:8080\n"
	if seedCA {
		seed += "mtls:\n  client_ca: |\n" + indentPEM(f.clientCA.PEM)
	}
	seed += `clients:
  - client_id: client-mtls
    token_endpoint_auth_method: tls_client_auth
    tls_client_auth_subject_dn: 'CN=client-mtls'
    tls_client_certificate_bound_access_tokens: true
    redirect_uris: [https://client.example/callback]
    grant_types: [client_credentials]
users:
  - username: alice
    password: test-only-password
`
	writeSeed(t, f.env, seed)
	cert, key := mtlstest.WriteKeyPair(t, dir, f.serverCA.Server(t))
	f.env["OAUTH2_MTLS_ADDR"] = "127.0.0.1:0"
	f.env["OAUTH2_MTLS_CERT"], f.env["OAUTH2_MTLS_KEY"] = cert, key
	f.env["OAUTH2_MTLS_BASE_URL"] = "https://127.0.0.1:8443"
	if fileCA {
		f.env["OAUTH2_MTLS_CLIENT_CA_FILE"] = mtlstest.WriteCA(t, dir, f.clientCA)
	}
	f.clientCert = f.clientCA.Client(t, pkix.Name{CommonName: "client-mtls"}).TLS

	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.mtlsLn, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx, app.Options{
			Getenv:       func(k string) string { return f.env[k] },
			Listener:     plain,
			MTLSListener: f.mtlsLn,
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
	}()
	f.plainBase, f.mtlsBase = "http://"+plain.Addr().String(), "https://"+f.mtlsLn.Addr().String()
	var (
		once    sync.Once
		stopErr error
	)
	f.stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case stopErr = <-done:
			case <-time.After(10 * time.Second):
				t.Error("Run did not return")
			}
		})
		return stopErr
	}
	// Wait for readiness or an early startup error.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			cancel()
			return nil, err
		default:
		}
		if resp, err := http.Get(f.plainBase + "/healthz"); err == nil {
			resp.Body.Close()
			t.Cleanup(func() { _ = f.stop() })
			return f, nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("server did not start")
	return nil, nil
}

func (f *mtlsFixture) client(cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{RootCAs: f.serverCA.Pool(), MinVersion: tls.VersionTLS12}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func TestMTLSListenerEndToEndWithSeedCA(t *testing.T) {
	f, err := bootMTLS(t, true, false)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"client-mtls"}}.Encode()
	post := func(c *http.Client, base string) (int, map[string]any) {
		resp, err := c.Post(base+"/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(form))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	code, body := post(f.client(&f.clientCert), f.mtlsBase)
	if code != http.StatusOK {
		t.Fatalf("mTLS token = %d %v", code, body)
	}
	if !strings.Contains(body["access_token"].(string), ".") {
		t.Fatalf("token = %v", body["access_token"])
	}
	// No certificate on the mTLS listener, and the plain listener: invalid_client.
	if code, body = post(f.client(nil), f.mtlsBase); code != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("no cert = %d %v", code, body)
	}
	if code, body = post(http.DefaultClient, f.plainBase); code != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Fatalf("plain = %d %v", code, body)
	}

	// Discovery and capabilities.
	_, _, meta := getJSON(t, f.plainBase+"/.well-known/oauth-authorization-server")
	if meta["tls_client_certificate_bound_access_tokens"] != true {
		t.Fatalf("metadata = %v", meta)
	}
	_, _, caps := getJSON(t, f.plainBase+"/conformance/capabilities")
	want := []any{"mtls", "storage-fault", "key-rotation", "step-up-acr-login", "step-up-protected-resource"}
	if !reflect.DeepEqual(caps["capabilities"], want) {
		t.Fatalf("capabilities = %v, want %v", caps, want)
	}
	if m, _ := caps["mtls"].(map[string]any); m["base_url"] != "https://127.0.0.1:8443" || caps["interface_version"] != float64(2) {
		t.Fatalf("capabilities = %v", caps)
	}
	if err := f.stop(); err != nil {
		t.Fatalf("shutdown = %v, want nil", err)
	}
}

func TestMTLSClientCAFileAlone(t *testing.T) {
	f, err := bootMTLS(t, false, true)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {"client-mtls"}}.Encode()
	resp, err := f.client(&f.clientCert).Post(f.mtlsBase+"/oauth/token", "application/x-www-form-urlencoded", strings.NewReader(form))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}

func TestMTLSRefusesAmbiguousOrMissingTrustAnchor(t *testing.T) {
	for name, tc := range map[string]struct{ seed, file bool }{"both": {true, true}, "neither": {false, false}} {
		if _, err := bootMTLS(t, tc.seed, tc.file); err == nil {
			t.Errorf("%s: Run started", name)
		}
	}
}

func TestMTLSDisabledAdvertisesStorageFaultAndKeyRotation(t *testing.T) {
	env := devEnv(t)
	writeSeed(t, env, seedBody)
	r := boot(t, env)
	_, _, meta := getJSON(t, r.base+"/.well-known/oauth-authorization-server")
	if _, ok := meta["tls_client_certificate_bound_access_tokens"]; ok {
		t.Fatalf("advertised without a listener: %v", meta)
	}
	_, _, caps := getJSON(t, r.base+"/conformance/capabilities")
	want := []any{"storage-fault", "key-rotation", "step-up-acr-login", "step-up-protected-resource"}
	if !reflect.DeepEqual(caps["capabilities"], want) {
		t.Fatalf("capabilities = %v", caps)
	}
	if _, ok := caps["mtls"]; ok {
		t.Fatalf("mtls advertised without listener: %v", caps)
	}
	_ = mtls.Thumbprint
}
