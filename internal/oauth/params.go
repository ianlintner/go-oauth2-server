package oauth

import (
	"net/url"
)

// Params is a set of OAuth request parameters in which every name occurs at
// most once, except for names explicitly opted in through
// ParseParamsWithRepeats (RFC 8707 resource). The only way to obtain one is
// ParseParams or ParseParamsWithRepeats, which refuse other duplicates before
// any value can be read, so a handler can never act on "the first of several"
// values (the net/http FormValue behavior), which is the root of
// parser-differential and parameter-pollution attacks.
//
// RFC 6749 §3.1: parameters sent without a value are treated as if they were
// omitted, and a parameter MUST NOT be included more than once.
type Params struct {
	v     map[string]string
	multi map[string][]string
}

// ParseParams parses a URL-encoded query string or form body. It returns an
// invalid_request error, and an empty Params, when any parameter name appears
// more than once (even with equal or empty values), when the encoding is
// malformed, or when the legacy ';' separator is used. Names are compared
// after percent-decoding, so "client%5Fid" collides with "client_id".
func ParseParams(raw string) (Params, error) {
	return ParseParamsWithRepeats(raw)
}

// ParseParamsWithRepeats is ParseParams with an explicit allow-list of
// parameter names that may repeat (RFC 8707 resource). Only those names keep
// every value; all other duplicates are still refused before any value is
// read.
func ParseParamsWithRepeats(raw string, allowedRepeats ...string) (Params, error) {
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return Params{}, InvalidRequest("malformed request parameters")
	}
	if err := checkDuplicates(vals, allowedRepeats); err != nil {
		return Params{}, err
	}
	return ParamsFromValues(vals, allowedRepeats...)
}

func checkDuplicates(vals url.Values, allowedRepeats []string) error {
	for name, list := range vals {
		if len(list) > 1 && !slicesContains(allowedRepeats, name) {
			_ = name // the name is deliberately not echoed back
			return InvalidRequest("duplicate parameter")
		}
	}
	return nil
}

func slicesContains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// ParamsFromValues builds Params from already-decoded values. Names outside
// allowedRepeats must not repeat. Empty values are treated as omitted.
func ParamsFromValues(vals url.Values, allowedRepeats ...string) (Params, error) {
	if err := checkDuplicates(vals, allowedRepeats); err != nil {
		return Params{}, err
	}
	p := Params{v: make(map[string]string, len(vals))}
	for name, list := range vals {
		kept := make([]string, 0, len(list))
		for _, v := range list {
			if v != "" {
				kept = append(kept, v)
			}
		}
		if len(kept) == 0 {
			continue // empty value == omitted
		}
		if slicesContains(allowedRepeats, name) {
			if p.multi == nil {
				p.multi = make(map[string][]string)
			}
			p.multi[name] = kept
		}
		p.v[name] = kept[0]
	}
	return p, nil
}

// Get returns the parameter's first non-empty value, or "" when it is absent
// or empty.
func (p Params) Get(name string) string { return p.v[name] }

// Values returns a defensive copy of every non-empty value of a repeated
// parameter, in request order. It is empty for names that cannot repeat.
func (p Params) Values(name string) []string {
	return append([]string(nil), p.multi[name]...)
}

// Has reports whether the parameter was supplied with a non-empty value.
func (p Params) Has(name string) bool {
	_, ok := p.v[name]
	return ok
}

// ParamsFromMap builds Params from already-decoded values that cannot repeat
// (the claims of a verified RFC 9101 request object). Empty values are
// treated as omitted, as in ParseParams.
func ParamsFromMap(m map[string]string) Params {
	p := Params{v: make(map[string]string, len(m))}
	for name, val := range m {
		if val != "" {
			p.v[name] = val
		}
	}
	return p
}
