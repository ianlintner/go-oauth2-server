package mtls

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"time"
)

// Thumbprint returns the RFC 8705 §3.1 x5t#S256 value of a certificate:
// base64url (no padding) of the SHA-256 of its DER encoding.
func Thumbprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ParseCAPool parses PEM CA certificates into a pool. It fails when the data
// holds no certificate, so an empty trust anchor can never be configured.
func ParseCAPool(pemData []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, errors.New("mtls: no PEM certificate found in the client CA data")
	}
	return pool, nil
}

// VerifyChain verifies that cert chains to the client CA pool for client
// authentication. Intermediates presented by the peer may be supplied.
func VerifyChain(cert *x509.Certificate, intermediates []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	if cert == nil || roots == nil {
		return errors.New("mtls: no certificate or trust anchor")
	}
	inter := x509.NewCertPool()
	for _, c := range intermediates {
		inter.AddCert(c)
	}
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

// ClientCertificate returns the leaf certificate a client proved possession of
// on this connection, or nil. The certificate is accepted only when the TLS
// stack verified a chain to the configured CA and the chain is verified again
// here (defence in depth against a mis-set tls.Config).
func ClientCertificate(state *tls.ConnectionState, roots *x509.CertPool, now time.Time) *x509.Certificate {
	if state == nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return nil
	}
	leaf := state.PeerCertificates[0]
	if VerifyChain(leaf, state.PeerCertificates[1:], roots, now) != nil {
		return nil
	}
	return leaf
}

// ServerConfig builds the TLS configuration of the native mTLS listener. A
// client certificate is requested but optional; any certificate that is
// presented must chain to clientCAs or the handshake fails
// (tls.VerifyClientCertIfGiven). TLS 1.2 is the floor.
func ServerConfig(certFile, keyFile string, clientCAs *x509.CertPool) (*tls.Config, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("mtls: load server certificate: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// LoadCAFile reads a PEM CA bundle from path.
func LoadCAFile(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- gosec: operator-configured CA path
	if err != nil {
		return nil, fmt.Errorf("mtls: read client CA file: %w", err)
	}
	return ParseCAPool(data)
}
