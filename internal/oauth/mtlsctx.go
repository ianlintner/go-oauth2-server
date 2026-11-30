package oauth

import (
	"context"
	"crypto/x509"
)

type clientCertCtx struct{}

// WithClientCert returns ctx carrying the leaf client certificate the HTTP
// layer verified on the native mTLS listener (chain to the configured client
// CA already checked). It must only ever be set from that listener's TLS
// connection; no request header can supply it.
func WithClientCert(ctx context.Context, cert *x509.Certificate) context.Context {
	return context.WithValue(ctx, clientCertCtx{}, cert)
}

// ClientCert returns the verified client certificate carried by ctx, or nil
// when the request did not arrive over the mTLS listener with one.
func ClientCert(ctx context.Context) *x509.Certificate {
	c, _ := ctx.Value(clientCertCtx{}).(*x509.Certificate)
	return c
}
