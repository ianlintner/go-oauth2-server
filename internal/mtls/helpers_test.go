package mtls_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func leafSlice(c *x509.Certificate) []*x509.Certificate  { return []*x509.Certificate{c} }
func chainsOf(c *x509.Certificate) [][]*x509.Certificate { return [][]*x509.Certificate{{c}} }

// withMultiValuedSubject returns a template whose subject is
// O=o / (CN=a + OU=b), the second RDN being multi-valued.
func withMultiValuedSubject(t *testing.T) *x509.Certificate {
	t.Helper()
	utf8 := func(oid asn1.ObjectIdentifier, v string) pkix.AttributeTypeAndValue {
		return pkix.AttributeTypeAndValue{Type: oid, Value: v}
	}
	seq := pkix.RDNSequence{
		{utf8(asn1.ObjectIdentifier{2, 5, 4, 10}, "o")},
		{utf8(asn1.ObjectIdentifier{2, 5, 4, 3}, "a"), utf8(asn1.ObjectIdentifier{2, 5, 4, 11}, "b")},
	}
	raw, err := asn1.Marshal(seq)
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{RawSubject: raw, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
}
