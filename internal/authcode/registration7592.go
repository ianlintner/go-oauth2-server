package authcode

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// RFC 7592 client configuration management. The registration_access_token is
// a bearer credential: it is shown to the client exactly once (in the RFC 7591
// response) and only its SHA-256 digest is persisted, like an authorization
// code or refresh token. Verification compares digests in constant time and
// performs the same digest computation for a missing client or static client,
// so no response distinguishes an unknown client from a wrong token.

// registrationTokenBytes is 384 bits, comfortably above the entropy of a
// client secret and high enough that a token cannot be guessed online.
const registrationTokenBytes = 48

var dummyRegistrationDigest = hashRegistrationToken("dummy-registration-token")

func hashRegistrationToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// registrationTokenDigest is the hex SHA-256 digest stored in
// oauth.Client.RegistrationTokenHash.
func registrationTokenDigest(token string) string {
	return hex.EncodeToString(hashRegistrationToken(token))
}

// validRegistrationTokenDigest compares a presented token digest with the
// stored one in constant time. A missing or static client compares against a
// dummy digest so its timing is the same as a wrong token for a real client.
func validRegistrationTokenDigest(storedHex string, got []byte) bool {
	want, err := hex.DecodeString(storedHex)
	validStored := err == nil && len(want) == sha256.Size
	if !validStored {
		want = dummyRegistrationDigest
	}
	return subtle.ConstantTimeCompare(want, got) == 1 && validStored
}

func invalidRegistrationToken() error {
	return oauth.InvalidToken("invalid registration_access_token")
}

// AuthenticateRegistrationClient resolves the client named by the management
// path and checks its registration_access_token. Every failure — malformed
// header, unknown/static client, wrong token — is the same 401 invalid_token
// so the endpoint cannot be used to enumerate client IDs.
func (s *Service) AuthenticateRegistrationClient(ctx context.Context, clientID, authorization string) (oauth.Client, error) {
	var presented string
	if strings.HasPrefix(authorization, "Bearer ") {
		presented = strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
	}
	// Compute the digest before the lookup so an unknown client, a static
	// client and a wrong token all pay the same hashing cost.
	got := hashRegistrationToken(presented)
	c, err := s.store.Clients().Get(ctx, clientID)
	if errors.Is(err, oauth.ErrNotFound) {
		validRegistrationTokenDigest("", got)
		return oauth.Client{}, invalidRegistrationToken()
	}
	if err != nil {
		return oauth.Client{}, oauth.ServerError(err)
	}
	if !validRegistrationTokenDigest(c.RegistrationTokenHash, got) {
		return oauth.Client{}, invalidRegistrationToken()
	}
	return c, nil
}

// ReadRegistration is RFC 7592 §2.1. The response is the current registered
// metadata; the presented registration token is echoed as required by §3.
func (s *Service) ReadRegistration(client oauth.Client, issuer, presented string) RegistrationResponse {
	return registrationResponse(client, issuer, "", presented)
}

// UpdateRegistration is RFC 7592 §2.2: full replacement of the metadata,
// under the same validation as registration. The presented client_secret is
// never allowed to replace the stored secret: it is ignored (rather than
// rejected), mirroring the reference implementation.
func (s *Service) UpdateRegistration(ctx context.Context, c oauth.Client, req RegistrationRequest, allowedScopes []string, issuer, presented string) (RegistrationResponse, error) {
	if req.ClientID != "" && req.ClientID != c.ID {
		return RegistrationResponse{}, oauth.InvalidRequest("client_id must match the registration_client_uri")
	}
	updated, err := s.buildRegisteredClient(req, allowedScopes, c.ID)
	if err != nil {
		return RegistrationResponse{}, err
	}
	// RFC 7592 §2.2: client_secret is not an updatable member. Keep both the
	// verifier and the key used by client_secret_jwt.
	updated.SecretHash = c.SecretHash
	updated.ClientSecretJWT = c.ClientSecretJWT
	updated.RegistrationTokenHash = c.RegistrationTokenHash
	if err := s.store.Clients().Update(ctx, updated); err != nil {
		if errors.Is(err, oauth.ErrNotFound) {
			return RegistrationResponse{}, invalidRegistrationToken()
		}
		return RegistrationResponse{}, oauth.ServerError(err)
	}
	return registrationResponse(updated, issuer, "", presented), nil
}

// DeleteRegistration is RFC 7592 §2.3. It removes the client (and therefore
// its registration token) and revokes the access and refresh tokens already
// issued to it. Grants and sessions that belong to other clients are left
// alone; the store has no per-client grant table, so revocation is limited to
// token records keyed by client_id and the grants found on those records.
func (s *Service) DeleteRegistration(ctx context.Context, c oauth.Client) error {
	err := s.store.WithTx(ctx, func(ctx context.Context, tx oauth.Repositories) error {
		if _, err := tx.RefreshTokens().RevokeByClient(ctx, c.ID, s.clock.Now()); err != nil {
			return err
		}
		if _, err := tx.AccessTokens().RevokeByClient(ctx, c.ID, s.clock.Now()); err != nil {
			return err
		}
		return tx.Clients().Delete(ctx, c.ID)
	})
	if err != nil {
		return oauth.ServerError(err)
	}
	return nil
}

// registrationResponse builds the common RFC 7591/7592 response. Only the
// initial registration carries a rawSecret; management responses echo the
// presented registration token as required by RFC 7592 §3. Since this server
// persists only hashes, a client_secret can never be repeated on a management
// response (RFC 7592 §3 permits omitting it).
func registrationResponse(c oauth.Client, issuer, rawSecret, presentedToken string) RegistrationResponse {
	base := strings.TrimRight(issuer, "/")
	resp := RegistrationResponse{
		ClientID:                          c.ID,
		ClientSecret:                      rawSecret,
		RegistrationAccessToken:           presentedToken,
		RegistrationClientURI:             base + "/connect/register/" + c.ID,
		RedirectURIs:                      c.RedirectURIs,
		ClientName:                        c.Name,
		TokenEndpointAuthMethod:           c.AuthMethod,
		GrantTypes:                        c.GrantTypes,
		ResponseTypes:                     []string{"code"},
		Scope:                             strings.Join(c.Scopes, " "),
		PostLogoutRedirectURIs:            c.PostLogoutRedirectURIs,
		FrontchannelLogoutURI:             c.FrontchannelLogoutURI,
		FrontchannelLogoutSessionRequired: c.FrontchannelLogoutSessionRequired,
		BackchannelLogoutURI:              c.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired:  c.BackchannelLogoutSessionRequired,
	}
	return resp
}
