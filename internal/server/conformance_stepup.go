package server

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// stepUpProtected is the conformance-only RFC 9470 resource (contract §7.13).
// Authenticate before evaluating the caller's requested assurance level: a
// bad credential must never elicit a step-up challenge.
func (h *oauthHandlers) stepUpProtected(w http.ResponseWriter, r *http.Request) {
	value := bearerToken(r.Header.Get("Authorization"))
	if value == "" {
		w.Header().Set("WWW-Authenticate", h.bearerChallenge(""))
		writeBearerError(w, http.StatusUnauthorized, "invalid_request")
		return
	}
	if h.tokens == nil {
		WriteError(w, oauth.ServerError(errNoTokenService))
		return
	}
	verified, err := h.tokens.VerifyAccessToken(r.Context(), value)
	// This fixture supports only plain bearer tokens, not sender proofs.
	if err != nil || !slices.Contains(verified.Audience, h.issuer) || verified.JKT != "" || verified.X5tS256 != "" {
		w.Header().Set("WWW-Authenticate", h.bearerChallenge("invalid_token"))
		writeBearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}

	// URL.Query silently discards malformed pairs, potentially removing a
	// constraint. Reject those and ambiguous repeated parameters instead.
	q, err := url.ParseQuery(r.URL.RawQuery)
	acr := q.Get("acr")
	if err != nil || len(q["acr"]) > 1 || len(q["max_age"]) > 1 || (q.Has("acr") && !safeStepUpACR(acr)) {
		writeBearerError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	satisfied := acr == "" || verified.ACR == acr
	var maxAge uint64
	if q.Has("max_age") {
		maxAge, err = strconv.ParseUint(q.Get("max_age"), 10, 64)
		if err != nil {
			writeBearerError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		// auth_time is a NumericDate in whole seconds. Compare in the same
		// units without multiplying a caller-supplied age by time.Second.
		now, auth := h.clock.Now(), verified.AuthTime
		elapsed := now.Unix() - auth.Unix()
		if auth.IsZero() || auth.After(now) || elapsed < 0 || uint64(elapsed) > maxAge {
			satisfied = false
		}
	}
	if satisfied {
		writeJSON(w, http.StatusOK, struct{}{})
		return
	}

	challenge := `Bearer error="insufficient_user_authentication", error_description="Stronger or more recent authentication required"`
	if acr != "" {
		challenge += `, acr_values="` + acr + `"`
	}
	if q.Has("max_age") {
		challenge += `, max_age="` + strconv.FormatUint(maxAge, 10) + `"`
	}
	w.Header().Set("WWW-Authenticate", challenge+`, resource_metadata="`+h.resourceMetadata()+`"`)
	writeBearerError(w, http.StatusUnauthorized, "insufficient_user_authentication")
}

// Require a single visible ASCII ACR that can be copied verbatim into a
// quoted auth-param. Spaces separate multiple values in acr_values.
func safeStepUpACR(acr string) bool {
	for _, c := range acr {
		if c < '!' || c > '~' || c == '"' || c == '\\' {
			return false
		}
	}
	return acr != ""
}
