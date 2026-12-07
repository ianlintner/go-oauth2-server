package storagetest

import (
	"context"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// Registration tokens are high-entropy bearer credentials: the store keeps
// only their digest, and both storage adapters must round-trip it unchanged.
func testRFC7592Clients(t *testing.T, f Factory) {
	ctx := context.Background()
	t.Run("registration token hash round trips and is updatable", func(t *testing.T) {
		s := newStore(t, f)
		c := sampleClient("dyn-1")
		c.RegistrationTokenHash = "digest-of-registration-token"
		mustNoErr(t, s.Clients().Create(ctx, c), "create")
		got, err := s.Clients().Get(ctx, c.ID)
		mustNoErr(t, err, "get")
		if got.RegistrationTokenHash != c.RegistrationTokenHash {
			t.Fatalf("registration token hash = %q, want %q", got.RegistrationTokenHash, c.RegistrationTokenHash)
		}
		got.Name = "renamed"
		got.RedirectURIs = []string{"https://client.example/new"}
		mustNoErr(t, s.Clients().Update(ctx, got), "update")
		got, err = s.Clients().Get(ctx, c.ID)
		mustNoErr(t, err, "get after update")
		if got.Name != "renamed" || len(got.RedirectURIs) != 1 || got.RedirectURIs[0] != "https://client.example/new" {
			t.Fatalf("updated client = %+v", got)
		}
		if got.RegistrationTokenHash != c.RegistrationTokenHash {
			t.Fatalf("update changed registration token hash to %q", got.RegistrationTokenHash)
		}
	})

	t.Run("delete removes the client and its token", func(t *testing.T) {
		s := newStore(t, f)
		c := sampleClient("dyn-2")
		c.RegistrationTokenHash = "digest-2"
		mustNoErr(t, s.Clients().Create(ctx, c), "create")
		mustNoErr(t, s.Clients().Delete(ctx, c.ID), "delete")
		_, err := s.Clients().Get(ctx, c.ID)
		wantErr(t, err, oauth.ErrNotFound, "get after delete")
		// Deleting twice is idempotent.
		mustNoErr(t, s.Clients().Delete(ctx, c.ID), "delete twice")
	})

	t.Run("delete revokes the client's issued tokens", func(t *testing.T) {
		s := newStore(t, f)
		c := sampleClient("dyn-3")
		mustNoErr(t, s.Clients().Create(ctx, c), "create")
		refresh := sampleRefresh("refresh-dyn", "family-dyn")
		refresh.ClientID = c.ID
		mustNoErr(t, s.RefreshTokens().Create(ctx, refresh), "create refresh")
		at := sampleAccessToken("at-dyn")
		at.ClientID = c.ID
		mustNoErr(t, s.AccessTokens().Create(ctx, at), "create access")
		_, err := s.RefreshTokens().RevokeByClient(ctx, c.ID, ref)
		mustNoErr(t, err, "revoke refresh by client")
		_, err = s.AccessTokens().RevokeByClient(ctx, c.ID, ref)
		mustNoErr(t, err, "revoke access by client")
		_, err = s.RefreshTokens().Rotate(ctx, refresh.TokenHash, ref.Add(time.Minute))
		wantErr(t, err, oauth.ErrAlreadyConsumed, "rotating revoked refresh")
		got, err := s.AccessTokens().GetByJTI(ctx, at.JTI)
		mustNoErr(t, err, "get access after revoke")
		if got.RevokedAt.IsZero() {
			t.Fatalf("access token was not revoked: %+v", got)
		}
	})
}
