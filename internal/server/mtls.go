package server

import (
	"crypto/x509"
	"net/http"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// WithClientCertificate wraps the handler served on the native mTLS listener.
// When the TLS connection carries a client certificate that chains to roots
// (verified by the TLS stack and again here), the leaf is placed in the request
// context for tls_client_auth and certificate-bound tokens. Nothing else can
// put a certificate in the context: no request header is consulted, so a
// forwarded certificate header is ignored. Any context value a caller already
// attached is irrelevant because the wrapper builds the request context from
// the connection alone.
//
// The plain-HTTP listener must not be wrapped; it never yields a certificate.
func WithClientCertificate(next http.Handler, roots *x509.CertPool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cert := mtls.ClientCertificate(r.TLS, roots, time.Now()); cert != nil {
			r = r.WithContext(oauth.WithClientCert(r.Context(), cert))
		}
		next.ServeHTTP(w, r)
	})
}

// capabilities serves the conformance contract's SUT interface v2
// advertisement (section 7.2). It is mounted only in conformance mode. mtls is
// advertised only when the native listener is configured; storage-fault is
// always advertised there because the toggle is mounted in that mode.
func capabilities(mtlsBaseURL string, providerBaseURLConfigurable, keyRotation bool) http.HandlerFunc {
	body := map[string]any{"interface_version": 2}
	var caps []string
	if mtlsBaseURL != "" {
		caps = append(caps, "mtls")
		body["mtls"] = map[string]any{"base_url": mtlsBaseURL}
	}
	if providerBaseURLConfigurable {
		caps = append(caps, "provider-base-url-configurable")
	}
	caps = append(caps, "storage-fault")
	if keyRotation {
		caps = append(caps, "key-rotation")
	}
	body["capabilities"] = append(caps, "step-up-acr-login", "step-up-protected-resource")
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, body)
	}
}
