package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// RFC 7592 client configuration endpoint. The route is mounted only when
// dynamic registration is enabled, at /connect/register/{client_id}.

// clientConfiguration dispatches GET/PUT/DELETE for a registered client. An
// unknown client, a static client and a token belonging to another client are
// all answered with the same 401 challenge, so a caller cannot enumerate
// client IDs by probing this endpoint.
func (h *oauthHandlers) clientConfiguration(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/connect/register/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	c, err := h.svc.AuthenticateRegistrationClient(r.Context(), id, r.Header.Get("Authorization"))
	if err != nil {
		if oauth.AsError(err) != nil && oauth.AsError(err).Code == oauth.CodeInvalidToken {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			writeBearerError(w, http.StatusUnauthorized, "invalid_token")
			return
		}
		h.fail(w, r, err)
		return
	}
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	switch r.Method {
	case http.MethodGet:
		resp := h.svc.ReadRegistration(c, h.issuer, token)
		writeJSON(w, http.StatusOK, resp)
	case http.MethodPut:
		req, ok := decodeRegistrationRequest(w, r)
		if !ok {
			return
		}
		resp, err := h.svc.UpdateRegistration(r.Context(), c, req, h.registrationScopes, h.issuer, token)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	case http.MethodDelete:
		if err := h.svc.DeleteRegistration(r.Context(), c); err != nil {
			h.fail(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		methodNotAllowed(w, strings.Join([]string{http.MethodGet, http.MethodPut, http.MethodDelete}, ", "))
	}
}

// decodeRegistrationRequest is shared by RFC 7591 registration and RFC 7592
// replacement: both require a JSON object, reject members this server
// understands but does not support, and use the same metadata validation.
func decodeRegistrationRequest(w http.ResponseWriter, r *http.Request) (authcode.RegistrationRequest, bool) {
	var req authcode.RegistrationRequest
	if mt := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]); !strings.EqualFold(mt, "application/json") {
		writeDecodeError(w, oauth.InvalidClientMetadata("content type must be application/json"))
		return req, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		writeDecodeError(w, oauth.InvalidClientMetadata("request body is unreadable or too large"))
		return req, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		writeDecodeError(w, oauth.InvalidClientMetadata("body must be a JSON object"))
		return req, false
	}
	for k := range raw {
		if unsupportedRegistrationFields[k] {
			writeDecodeError(w, oauth.InvalidClientMetadata("unsupported client metadata member"))
			return req, false
		}
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	if err := dec.Decode(&req); err != nil {
		var ute *json.UnmarshalTypeError
		if errors.As(err, &ute) && ute.Field == "redirect_uris" {
			writeDecodeError(w, oauth.InvalidRedirectURI("redirect_uris must be an array of strings"))
			return req, false
		}
		writeDecodeError(w, oauth.InvalidClientMetadata("client metadata has the wrong type"))
		return req, false
	}
	return req, true
}

// writeDecodeError emits the registration error shape without needing an
// oauthHandlers receiver (the same body as h.fail would write).
func writeDecodeError(w http.ResponseWriter, err error) {
	WriteError(w, err)
}
