package authcode

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// RFC 9396 rich authorization requests.
//
// The reference advertises "openid" plus each registered resource's types
// (rust-oauth2-server@2482758d handlers/wellknown.rs). This port has no
// resource registry, so the extra types come from configuration. Unlike the
// reference, which only checks that the value is JSON, every element is
// validated here as RFC 9396 §2 and §5 require: a JSON object with a string
// type the server supports, and well-typed common fields.

// DefaultAuthorizationDetailsType is always supported, as in the reference.
const DefaultAuthorizationDetailsType = "openid"

// maxAuthorizationDetails bounds the number of elements in one request; the
// body limit already bounds the size.
const maxAuthorizationDetails = 32

// AuthorizationDetailsTypes returns the RFC 9396 §10
// authorization_details_types_supported metadata value.
func (s *Service) AuthorizationDetailsTypes() []string {
	return slices.Clone(s.rarTypes)
}

func supportedRARTypes(configured []string) []string {
	out := []string{DefaultAuthorizationDetailsType}
	for _, t := range configured {
		if t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// parseAuthorizationDetails validates an authorization_details parameter and
// returns its canonical JSON encoding ("" when raw is ""). Every failure is
// invalid_authorization_details (RFC 9396 §5).
func (s *Service) parseAuthorizationDetails(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	bad := oauth.InvalidAuthorizationDetails
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.UseNumber()
	var details []any
	if err := dec.Decode(&details); err != nil {
		return "", bad("authorization_details must be a JSON array of objects")
	}
	if dec.More() {
		return "", bad("authorization_details must be a single JSON array")
	}
	if len(details) == 0 {
		return "", bad("authorization_details must not be empty")
	}
	if len(details) > maxAuthorizationDetails {
		return "", bad("too many authorization_details elements")
	}
	for _, d := range details {
		obj, ok := d.(map[string]any)
		if !ok {
			return "", bad("every authorization_details element must be a JSON object")
		}
		typ, ok := obj["type"].(string)
		if !ok || typ == "" {
			return "", bad("every authorization_details element requires a string type")
		}
		if !slices.Contains(s.rarTypes, typ) {
			return "", bad("authorization_details type is not supported")
		}
		// RFC 9396 §2.2 common data fields: arrays of strings, and a string
		// identifier. Type-specific fields are not interpreted.
		for _, f := range []string{"locations", "actions", "datatypes", "privileges"} {
			v, present := obj[f]
			if !present {
				continue
			}
			if !stringArray(v) {
				return "", bad("authorization_details " + f + " must be an array of strings")
			}
		}
		if v, present := obj["identifier"]; present {
			if _, ok := v.(string); !ok {
				return "", bad("authorization_details identifier must be a string")
			}
		}
	}
	out, err := json.Marshal(details)
	if err != nil {
		return "", oauth.ServerError(err)
	}
	return string(out), nil
}

func stringArray(v any) bool {
	arr, ok := v.([]any)
	if !ok {
		return false
	}
	for _, e := range arr {
		if _, ok := e.(string); !ok {
			return false
		}
	}
	return true
}

// boundAuthorizationDetails resolves the authorization_details of a token
// request against those an artifact (code or refresh family) was granted.
// Omitted inherits the grant; otherwise every requested element must equal a
// granted one (RFC 9396 §6.1: a token request can narrow, never widen). The
// reference lets the token request replace the granted value; RFC 9396 wins.
func (s *Service) boundAuthorizationDetails(granted, requested string) (string, error) {
	if requested == "" {
		return granted, nil
	}
	req, err := s.parseAuthorizationDetails(requested)
	if err != nil {
		return "", err
	}
	if granted == "" {
		return "", oauth.InvalidAuthorizationDetails("authorization_details were not granted for this authorization")
	}
	var have, want []any
	if err := json.Unmarshal([]byte(granted), &have); err != nil {
		return "", oauth.ServerError(err)
	}
	if err := json.Unmarshal([]byte(req), &want); err != nil {
		return "", oauth.ServerError(err)
	}
	for _, w := range want {
		if !slices.ContainsFunc(have, func(h any) bool { return reflect.DeepEqual(h, w) }) {
			return "", oauth.InvalidAuthorizationDetails("authorization_details exceed those granted")
		}
	}
	return req, nil
}
