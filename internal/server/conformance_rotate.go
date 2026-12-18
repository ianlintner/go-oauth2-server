package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// rotateSigningKeyHandler implements the conformance-only control in §7.14.
func rotateSigningKeyHandler(rotator KeyRotator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		grace, ok := decodeRotationRequest(r.Body)
		if !ok {
			WriteError(w, oauth.InvalidRequest("expected RS256 alg and integer grace_seconds within the rotation limit"))
			return
		}
		newKID, prevKID, err := rotator.Rotate("RS256", grace)
		if err != nil || newKID == "" || prevKID == "" {
			WriteError(w, oauth.ServerError(err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"new_kid": newKID, "previous_kid": prevKID})
	}
}

// Read tokens rather than a struct: neither case folding nor duplicate members
// are allowed. Validate the entire request before touching the signing key.
func decodeRotationRequest(r io.Reader) (time.Duration, bool) {
	body, err := io.ReadAll(io.LimitReader(r, 4097))
	if err != nil || len(body) > 4096 {
		return 0, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return 0, false
	}
	var seenAlg, seenGrace bool
	var grace time.Duration
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return 0, false
		}
		value, err := dec.Token()
		if err != nil {
			return 0, false
		}
		switch key {
		case "alg":
			if seenAlg || value != "RS256" {
				return 0, false
			}
			seenAlg = true
		case "grace_seconds":
			n, ok := value.(json.Number)
			if seenGrace || !ok {
				return 0, false
			}
			// JSON excludes leading zeros; ParseUint rejects signs (including
			// -0), fractions and exponents. Check bounds before multiplying.
			seconds, err := strconv.ParseUint(n.String(), 10, 32)
			if err != nil || seconds > uint64(jwt.MaxRotationGrace/time.Second) {
				return 0, false
			}
			grace = time.Duration(seconds) * time.Second
			seenGrace = true
		default:
			return 0, false
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || !seenAlg || !seenGrace {
		return 0, false
	}
	var extra any
	return grace, dec.Decode(&extra) == io.EOF
}
