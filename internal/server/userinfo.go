package server

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/mtls"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// ---- GET /oauth/userinfo ----

// resourceMetadata is the RFC 9728 §5.1 challenge parameter value: the URL of
// this server's own protected resource metadata document.
func (h *oauthHandlers) resourceMetadata() string {
	return issuerMetadataURL(h.issuer)
}

// bearerChallenge builds the RFC 6750 §3 Bearer challenge with the RFC 9728
// §5.1 resource_metadata parameter. Missing credentials omit error; every
// other failure is invalid_token.
func (h *oauthHandlers) bearerChallenge(code string) string {
	params := `resource_metadata="` + h.resourceMetadata() + `"`
	if code != "" {
		return `Bearer error="` + code + `", ` + params
	}
	return `Bearer ` + params
}

// userinfo is the profile's protected resource (RFC 6750 §2). It accepts a
// bearer access token presented in the Authorization header and returns the
// subject it identifies. The RFC 6750 challenge it emits on failure is
// narrower than the token-endpoint challenge: the contract scenarios pin the
// exact header value, so it carries no realm and no error_description.
func (h *oauthHandlers) userinfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
		return
	}
	if h.tokens == nil {
		WriteError(w, oauth.ServerError(errNoTokenService))
		return
	}

	authz := r.Header.Get("Authorization")
	token, dpopScheme := bearerToken(authz), false
	if token == "" {
		token, dpopScheme = schemeToken(authz, "DPoP "), true
	}
	if token == "" {
		// No credentials: a bare Bearer challenge with no error attribute
		// (RFC 6750 §3) and an invalid_request body (RFC 6750 §3.1).
		w.Header().Set("WWW-Authenticate", h.bearerChallenge(""))
		writeBearerError(w, http.StatusUnauthorized, "invalid_request")
		return
	}

	verified, err := h.tokens.VerifyAccessToken(r.Context(), token)
	if err != nil {
		// Any bad, expired, revoked or unknown token is invalid_token.
		if dpopScheme {
			dpopChallenge(w, "invalid_token")
		} else {
			w.Header().Set("WWW-Authenticate", h.bearerChallenge("invalid_token"))
		}
		writeBearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}

	// Audience (RFC 9068 §4): this endpoint is a resource of the issuer, so a
	// token minted for another resource is not accepted here.
	if !slices.Contains(verified.Audience, h.issuer) {
		if dpopScheme {
			dpopChallenge(w, "invalid_token")
		} else {
			w.Header().Set("WWW-Authenticate", h.bearerChallenge("invalid_token"))
		}
		writeBearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}

	// Sender constraint (RFC 8705 §3). A certificate-bound token is honored
	// only on the mTLS listener with a verified client certificate whose
	// thumbprint equals cnf.x5t#S256. Plain Bearer, a missing or different
	// certificate, and the DPoP scheme are all invalid_token. (A token with
	// x5t#S256 has no jkt, so a DPoP-scheme request for it is refused by the
	// DPoP check below; a DPoP-bound token is never upgraded by a certificate.)
	if verified.X5tS256 != "" {
		cert := oauth.ClientCert(r.Context())
		if dpopScheme || cert == nil || subtle.ConstantTimeCompare([]byte(verified.X5tS256), []byte(mtls.Thumbprint(cert))) != 1 {
			if dpopScheme {
				dpopChallenge(w, "invalid_token")
			} else {
				w.Header().Set("WWW-Authenticate", h.bearerChallenge("invalid_token"))
			}
			writeBearerError(w, http.StatusUnauthorized, "invalid_token")
			return
		}
	}

	// Sender constraint (RFC 9449 §7). A token bound to a proof key is never
	// honored as a bare Bearer, and a token that is not bound is never
	// upgraded by presenting it under the DPoP scheme: both are invalid_token.
	if (verified.JKT != "") != dpopScheme || (dpopScheme && h.dpop == nil) {
		dpopChallenge(w, "invalid_token")
		writeBearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	if dpopScheme {
		// Resource-side nonces are opt-in (OAUTH2_DPOP_NONCE=all); the fresh
		// value rides on both the success and the use_dpop_nonce response.
		if h.nonceResources {
			h.setNonce(w)
		}
		code := h.checkResourceProof(r, token, verified.JKT)
		if code != "" {
			dpopChallenge(w, code)
			writeBearerError(w, http.StatusUnauthorized, code)
			return
		}
	}

	// A machine token (no user delegation, subject == its own client, no
	// openid) is not a credential for a user at all: invalid_token (RFC 6750
	// §3.1), not a scope shortfall. A token that does carry openid keeps the
	// insufficient_scope refusal below.
	if !verified.UserDelegated && verified.Subject == verified.ClientID &&
		!slices.Contains(strings.Fields(verified.Scope), "openid") {
		if dpopScheme {
			dpopChallenge(w, "invalid_token")
		} else {
			w.Header().Set("WWW-Authenticate", h.bearerChallenge("invalid_token"))
		}
		writeBearerError(w, http.StatusUnauthorized, "invalid_token")
		return
	}

	// Scope (OIDC Core §5.3.1, RFC 6750 §3.1): UserInfo serves only tokens
	// issued with the openid scope. The scope is read from the verified
	// claims. The client credentials grant refuses openid, so a token that
	// carries it was issued on behalf of a user.
	if !slices.Contains(strings.Fields(verified.Scope), "openid") {
		if dpopScheme {
			w.Header().Set("WWW-Authenticate", `DPoP error="insufficient_scope", scope="openid"`)
		} else {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
		}
		writeBearerError(w, http.StatusForbidden, "insufficient_scope")
		return
	}

	// A token recorded as user-delegated at issuance names a user, even when
	// the user id equals the client id. A token without that record may be a
	// machine token (RFC 9068 §2.2) issued before the client credentials grant
	// refused openid; when its subject is its own client it is refused with
	// the same scope challenge rather than returning a client id as a subject.
	if !verified.UserDelegated && verified.Subject == verified.ClientID {
		if dpopScheme {
			w.Header().Set("WWW-Authenticate", `DPoP error="insufficient_scope", scope="openid"`)
		} else {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
		}
		writeBearerError(w, http.StatusForbidden, "insufficient_scope")
		return
	}

	body := map[string]any{
		"sub": verified.Subject,
	}
	// Scope-gated claims (OIDC Core §5.4), from stored user data only.
	scopes := strings.Fields(verified.Scope)
	wantEmail, wantProfile := slices.Contains(scopes, "email"), slices.Contains(scopes, "profile")
	if wantEmail || wantProfile {
		u, ok, err := h.svc.UserByID(r.Context(), verified.Subject)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		if ok {
			if wantEmail && u.Email != "" {
				body["email"] = u.Email
			}
			if wantProfile && u.Username != "" {
				body["preferred_username"] = u.Username
			}
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// bearerToken extracts a bearer token from an Authorization header exactly as
// RFC 6750 §2.1 prescribes: the scheme must be "Bearer" (case-insensitive)
// followed by a single space and a non-empty token. Any other shape — a
// missing header, a different scheme, or a malformed value — is treated as
// "no credentials", so the caller answers with the bare challenge.
func bearerToken(header string) string { return schemeToken(header, "Bearer ") }

// schemeToken extracts the credential of an Authorization header whose scheme
// (with its trailing single space) is prefix, under the same strictness as
// bearerToken.
func schemeToken(header, prefix string) string {
	if len(header) <= len(prefix) {
		return ""
	}
	if !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	token := header[len(prefix):]
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return ""
	}
	return token
}

// writeBearerError writes the RFC 6750 §3.1 JSON error body for a protected
// resource. It is distinct from WriteError, which emits the token-endpoint
// challenge (realm, error_description) that the bearer scenarios must not
// carry.
func writeBearerError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	noStore(w)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
