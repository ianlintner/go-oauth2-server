package mtls_test

import (
	"crypto/tls"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/mtls/mtlstest"
)

func TestMatchSubject(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	cert := ca.Client(t, pkix.Name{CommonName: "client-mtls", Organization: []string{"Acme, Inc."}, Country: []string{"US"}}).Cert

	// pkix.Name.String of this subject is "CN=client-mtls,O=Acme\, Inc.,C=US"
	// (most specific first is encoded last; Go orders C, O, CN in the cert).
	cases := []struct {
		name, dn string
		want     bool
	}{
		{"exact", `CN=client-mtls,O=Acme\, Inc.,C=US`, true},
		{"hex escaped comma", `CN=client-mtls,O=Acme\2C Inc.,C=US`, true},
		{"lower case keyword", `cn=client-mtls,o=Acme\, Inc.,c=US`, true},
		{"oid keyword", `2.5.4.3=client-mtls,O=Acme\, Inc.,C=US`, true},
		{"escaped letter is not a valid escape", `CN=client\-mtls,O=Acme\, Inc.,C=US`, false},
		{"hex escaped letter", `CN=client\2dmtls,O=Acme\, Inc.,C=US`, true},
		{"rdn order matters", `C=US,O=Acme\, Inc.,CN=client-mtls`, false},
		{"value case differs", `CN=Client-MTLS,O=Acme\, Inc.,C=US`, false},
		{"prefix", `CN=client-mtls`, false},
		{"extra rdn", `OU=x,CN=client-mtls,O=Acme\, Inc.,C=US`, false},
		{"substring value", `CN=client,O=Acme\, Inc.,C=US`, false},
		{"trailing space differs", `CN=client-mtls ,O=Acme\, Inc.,C=US`, false},
		{"unescaped comma splits", `CN=client-mtls,O=Acme, Inc.,C=US`, false},
		{"multivalued rdn not in cert", `CN=client-mtls+OU=x,O=Acme\, Inc.,C=US`, false},
		{"unknown type", `FOO=bar`, false},
		{"empty", ``, false},
		{"garbage", `not a dn`, false},
		{"semicolon separator refused", `CN=client-mtls;O=Acme\, Inc.;C=US`, false},
	}
	for _, c := range cases {
		if got := mtls.MatchSubject(c.dn, cert); got != c.want {
			t.Errorf("%s: MatchSubject(%q) = %v, want %v", c.name, c.dn, got, c.want)
		}
	}
}

func TestMatchSubjectMultiValuedRDNIsOrderInsensitive(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	// Go encodes ExtraNames AVAs as their own RDNs, so build a multi-valued
	// RDN through RawSubject directly.
	cert := ca.Issue(t, withMultiValuedSubject(t)).Cert
	for _, dn := range []string{`CN=a+OU=b,O=o`, `OU=b+CN=a,O=o`} {
		if !mtls.MatchSubject(dn, cert) {
			t.Errorf("MatchSubject(%q) = false, want true", dn)
		}
	}
	for _, dn := range []string{`CN=a,OU=b,O=o`, `CN=a+OU=c,O=o`, `CN=a,O=o`} {
		if mtls.MatchSubject(dn, cert) {
			t.Errorf("MatchSubject(%q) = true, want false", dn)
		}
	}
}

func TestParseDNRejects(t *testing.T) {
	for _, dn := range []string{"", " ", "CN", "CN=a,", "CN=a\\", `CN=a"b`, "CN=a\\zz", "CN=#zz", "CN=#0c", "1..2=a", "01.2=a", "CN=a<b"} {
		if _, err := mtls.ParseDN(dn); err == nil {
			t.Errorf("ParseDN(%q) accepted", dn)
		}
	}
}

func TestHexValueForm(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	cert := ca.Client(t, pkix.Name{CommonName: "ab"}).Cert
	// UTF8String "ab" = 0C 02 61 62
	if !mtls.MatchSubject("CN=#0c026162", cert) {
		t.Error("hex form of the same value did not match")
	}
	if mtls.MatchSubject("CN=#0c026163", cert) {
		t.Error("hex form of a different value matched")
	}
}

func TestThumbprint(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	c := ca.Client(t, pkix.Name{CommonName: "x"}).Cert
	got := mtls.Thumbprint(c)
	if len(got) != 43 {
		t.Fatalf("thumbprint %q has length %d, want 43 (unpadded base64url SHA-256)", got, len(got))
	}
	if got == mtls.Thumbprint(ca.Cert) {
		t.Fatal("different certificates share a thumbprint")
	}
}

func TestVerifyChain(t *testing.T) {
	ca, other := mtlstest.NewCA(t, "ca"), mtlstest.NewCA(t, "other")
	leaf := ca.Client(t, pkix.Name{CommonName: "x"}).Cert
	if err := mtls.VerifyChain(leaf, nil, ca.Pool(), time.Now()); err != nil {
		t.Fatalf("trusted chain: %v", err)
	}
	if err := mtls.VerifyChain(leaf, nil, other.Pool(), time.Now()); err == nil {
		t.Fatal("chain to a different CA verified")
	}
	if err := mtls.VerifyChain(leaf, nil, ca.Pool(), time.Now().Add(48*time.Hour)); err == nil {
		t.Fatal("expired certificate verified")
	}
	srv := ca.Server(t).Cert // serverAuth only
	if err := mtls.VerifyChain(srv, nil, ca.Pool(), time.Now()); err == nil {
		t.Fatal("server-auth-only certificate accepted for client auth")
	}
}

func TestClientCertificateRequiresVerifiedChain(t *testing.T) {
	ca := mtlstest.NewCA(t, "ca")
	leaf := ca.Client(t, pkix.Name{CommonName: "x"}).Cert
	good := &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: leafSlice(leaf), VerifiedChains: chainsOf(leaf)}
	if mtls.ClientCertificate(good, ca.Pool(), time.Now()) == nil {
		t.Fatal("verified certificate rejected")
	}
	if mtls.ClientCertificate(nil, ca.Pool(), time.Now()) != nil {
		t.Fatal("nil state yielded a certificate")
	}
	unverified := &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: leafSlice(leaf)}
	if mtls.ClientCertificate(unverified, ca.Pool(), time.Now()) != nil {
		t.Fatal("certificate without a verified chain accepted")
	}
	if mtls.ClientCertificate(good, mtlstest.NewCA(t, "o").Pool(), time.Now()) != nil {
		t.Fatal("certificate accepted against the wrong CA pool")
	}
}
