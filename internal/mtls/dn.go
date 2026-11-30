// Package mtls implements the RFC 8705 pieces of mutual-TLS client
// authentication and certificate-bound access tokens: canonical comparison of
// a registered RFC 4514 distinguished name with a certificate subject, the
// x5t#S256 thumbprint, chain verification against the configured client CA,
// and the TLS configuration of the native mTLS listener.
//
// Nothing here trusts a proxy-forwarded certificate: a certificate is only
// ever taken from the TLS connection of the listener this process owns.
package mtls

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// ava is one attribute type and value, in canonical form.
type ava struct {
	oid string // dotted OID
	val string // decoded string value
}

// rdn is a set of AVAs, kept sorted so AVA order does not matter (the RDN is
// an ASN.1 SET, RFC 4514 §2.2).
type rdn []ava

// DN is a canonical distinguished name: RDNs in certificate (encoding) order,
// i.e. most general first, the reverse of the RFC 4514 string order.
type DN []rdn

var keywordOIDs = map[string]string{
	"cn": "2.5.4.3", "sn": "2.5.4.4", "serialnumber": "2.5.4.5",
	"c": "2.5.4.6", "l": "2.5.4.7", "st": "2.5.4.8", "street": "2.5.4.9",
	"o": "2.5.4.10", "ou": "2.5.4.11", "title": "2.5.4.12",
	"dc": "0.9.2342.19200300.100.1.25", "uid": "0.9.2342.19200300.100.1.1",
	"emailaddress": "1.2.840.113549.1.9.1",
}

// ErrInvalidDN is returned for a distinguished name that is malformed or that
// this package refuses to compare.
var ErrInvalidDN = errors.New("mtls: invalid distinguished name")

func dnErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidDN, fmt.Sprintf(format, args...))
}

func normalize(r rdn) rdn {
	sort.Slice(r, func(i, j int) bool {
		if r[i].oid != r[j].oid {
			return r[i].oid < r[j].oid
		}
		return r[i].val < r[j].val
	})
	return r
}

// ParseDN parses an RFC 4514 string representation into its canonical form.
// Only the RFC 4514 syntax is accepted: ',' separates RDNs, '+' joins the AVAs
// of a multi-valued RDN, attribute types are a known keyword or a dotted OID,
// and values use the backslash escapes (including hex pairs) or the '#' hex
// form of a BER string value.
func ParseDN(s string) (DN, error) {
	if strings.TrimSpace(s) == "" {
		return nil, dnErr("empty")
	}
	if !utf8.ValidString(s) {
		return nil, dnErr("not valid UTF-8")
	}
	p := &dnParser{s: s}
	var out DN // string order: most specific first
	for {
		r, err := p.rdn()
		if err != nil {
			return nil, err
		}
		out = append(out, normalize(r))
		if p.eof() {
			break
		}
		if p.peek() != ',' {
			return nil, dnErr("unexpected %q at offset %d", p.peek(), p.i)
		}
		p.i++
	}
	// Reverse into encoding order.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

type dnParser struct {
	s string
	i int
}

func (p *dnParser) eof() bool  { return p.i >= len(p.s) }
func (p *dnParser) peek() byte { return p.s[p.i] }

func (p *dnParser) rdn() (rdn, error) {
	var r rdn
	for {
		a, err := p.ava()
		if err != nil {
			return nil, err
		}
		r = append(r, a)
		if !p.eof() && p.peek() == '+' {
			p.i++
			continue
		}
		return r, nil
	}
}

func (p *dnParser) ava() (ava, error) {
	start := p.i
	for !p.eof() && p.peek() != '=' {
		c := p.peek()
		if c == ',' || c == '+' || c == '\\' || c == '"' {
			return ava{}, dnErr("malformed attribute type at offset %d", start)
		}
		p.i++
	}
	if p.eof() {
		return ava{}, dnErr("attribute without '=' at offset %d", start)
	}
	typ := p.s[start:p.i]
	p.i++ // '='
	oid, err := attrOID(typ)
	if err != nil {
		return ava{}, err
	}
	val, err := p.value()
	if err != nil {
		return ava{}, err
	}
	return ava{oid: oid, val: val}, nil
}

func attrOID(t string) (string, error) {
	if t == "" {
		return "", dnErr("empty attribute type")
	}
	if t[0] >= '0' && t[0] <= '9' {
		// numericoid: digits and dots, no empty arcs, no leading zeros.
		arcs := strings.Split(t, ".")
		if len(arcs) < 2 {
			return "", dnErr("malformed OID %q", t)
		}
		for _, a := range arcs {
			if a == "" || (len(a) > 1 && a[0] == '0') || strings.Trim(a, "0123456789") != "" {
				return "", dnErr("malformed OID %q", t)
			}
		}
		return t, nil
	}
	if oid, ok := keywordOIDs[strings.ToLower(t)]; ok {
		return oid, nil
	}
	return "", dnErr("unknown attribute type %q", t)
}

func (p *dnParser) value() (string, error) {
	if p.eof() {
		return "", nil // empty value
	}
	if p.peek() == '#' {
		p.i++
		start := p.i
		for !p.eof() && p.peek() != ',' && p.peek() != '+' {
			p.i++
		}
		raw, err := hex.DecodeString(p.s[start:p.i])
		if err != nil || len(raw) == 0 {
			return "", dnErr("malformed hex value")
		}
		var v any
		rest, err := asn1.Unmarshal(raw, &v)
		if err != nil || len(rest) != 0 {
			return "", dnErr("hex value is not a single BER element")
		}
		str, ok := v.(string)
		if !ok {
			return "", dnErr("hex value is not a string type")
		}
		return str, nil
	}
	var b []byte
	for !p.eof() {
		c := p.peek()
		switch c {
		case ',', '+':
			return finishValue(b)
		case '"', '<', '>', ';', '=':
			// RFC 4514 §2.4: these must be escaped.
			return "", dnErr("unescaped %q at offset %d", c, p.i)
		case '\\':
			p.i++
			if p.eof() {
				return "", dnErr("dangling escape")
			}
			e := p.peek()
			if isHex(e) {
				if p.i+1 >= len(p.s) || !isHex(p.s[p.i+1]) {
					return "", dnErr("malformed hex escape")
				}
				v, _ := hex.DecodeString(p.s[p.i : p.i+2])
				b = append(b, v[0])
				p.i += 2
				continue
			}
			switch e {
			case ' ', '"', '#', '+', ',', ';', '<', '=', '>', '\\':
				b = append(b, e)
				p.i++
			default:
				return "", dnErr("invalid escape at offset %d", p.i)
			}
		default:
			b = append(b, c)
			p.i++
		}
	}
	return finishValue(b)
}

func finishValue(b []byte) (string, error) {
	if !utf8.Valid(b) {
		return "", dnErr("value is not valid UTF-8")
	}
	return string(b), nil
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// SubjectDN returns the canonical form of a certificate's subject, read from
// its raw DER so the RDN grouping and order are exact. A subject with an
// attribute value that is not a string type is refused: it can never match a
// registered name.
func SubjectDN(cert *x509.Certificate) (DN, error) {
	var seq pkix.RDNSequence
	rest, err := asn1.Unmarshal(cert.RawSubject, &seq)
	if err != nil || len(rest) != 0 {
		return nil, dnErr("certificate subject is malformed")
	}
	if len(seq) == 0 {
		return nil, dnErr("certificate subject is empty")
	}
	out := make(DN, 0, len(seq))
	for _, set := range seq {
		var r rdn
		for _, atv := range set {
			s, ok := atv.Value.(string)
			if !ok {
				return nil, dnErr("certificate subject has a non-string attribute")
			}
			r = append(r, ava{oid: atv.Type.String(), val: s})
		}
		out = append(out, normalize(r))
	}
	return out, nil
}

// Equal reports exact equality of two canonical names: the same RDNs in the
// same order, each with the same attribute types and values. There is no case
// folding, whitespace trimming or prefix matching.
func (d DN) Equal(o DN) bool {
	if len(d) == 0 || len(d) != len(o) {
		return false
	}
	for i := range d {
		if len(d[i]) != len(o[i]) {
			return false
		}
		for j := range d[i] {
			if d[i][j] != o[i][j] {
				return false
			}
		}
	}
	return true
}

// MatchSubject reports whether cert's subject equals the registered RFC 4514
// name. Any parse failure on either side is a mismatch.
func MatchSubject(registered string, cert *x509.Certificate) bool {
	want, err := ParseDN(registered)
	if err != nil {
		return false
	}
	got, err := SubjectDN(cert)
	if err != nil {
		return false
	}
	return want.Equal(got)
}
