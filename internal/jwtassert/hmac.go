package jwtassert

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"hash"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// sharedSecretVerifier lets VerifyHMAC use the raw client secret as the HMAC
// key. go-jose's built-in symmetric verifier refuses keys shorter than the
// hash output; RFC 7523 keys the assertion with the secret as issued, and the
// reference accepts short secrets, so the digest is computed here instead.
// go-jose still parses the compact JWS, restricts the algorithm and checks
// critical headers; ParseSignedCompact is called with only HMAC algorithms.
type sharedSecretVerifier []byte

func (v sharedSecretVerifier) VerifyPayload(input, signature []byte, alg jose.SignatureAlgorithm) error {
	var newHash func() hash.Hash
	switch alg {
	case jose.HS256:
		newHash = sha256.New
	case jose.HS384:
		newHash = sha512.New384
	case jose.HS512:
		newHash = sha512.New
	default:
		return errors.New("unsupported HMAC algorithm for client_secret_jwt")
	}
	mac := hmac.New(newHash, v)
	mac.Write(input)
	if !hmac.Equal(mac.Sum(nil), signature) {
		return errors.New("bad HMAC signature")
	}
	return nil
}

// VerifyHMAC verifies a compact JWS signed with one of the supplied symmetric
// algorithms using secret as the shared key, then applies the RFC 7523 §2
// required-claim policy. Callers pass only HS256/HS384/HS512: restricting the
// parsed algorithms makes alg: none and every asymmetric algorithm fail before
// any key material is used, so there is no algorithm-confusion path.
//
// This is deliberately separate from Verify: VerifySignature only accepts
// public verification keys, which is the right invariant for JWKS-backed
// assertions but cannot key an HMAC secret.
func VerifyHMAC(token string, secret []byte, algs []jose.SignatureAlgorithm, now time.Time) (Result, error) {
	jws, err := jose.ParseSignedCompact(token, algs)
	if err != nil {
		return Result{}, oauth.InvalidGrant("assertion validation failed: malformed JWS")
	}
	if len(jws.Signatures) != 1 {
		return Result{}, oauth.InvalidGrant("assertion must have exactly one signature")
	}
	header := jws.Signatures[0].Header
	if raw, present := header.ExtraHeaders["typ"]; present {
		typ, ok := raw.(string)
		if !ok || !strings.EqualFold(typ, "JWT") {
			return Result{}, oauth.InvalidGrant("assertion validation failed: unexpected typ")
		}
	}
	if len(secret) == 0 {
		return Result{}, oauth.InvalidGrant("assertion validation failed: no verification secret")
	}
	payload, err := jws.Verify(sharedSecretVerifier(secret))
	if err != nil {
		return Result{}, oauth.InvalidGrant("assertion validation failed: bad signature")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Result{}, oauth.InvalidGrant("assertion validation failed: invalid claims")
	}
	return validateClaims(Result{Claims: claims, Header: header}, now)
}
