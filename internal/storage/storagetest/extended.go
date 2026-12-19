package storagetest

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

func sampleDevice(dh, uh string) oauth.DeviceCode {
	return oauth.DeviceCode{
		DeviceCodeHash: dh, UserCodeHash: uh, ClientID: "client-dev", Scope: "read",
		Status: oauth.DevicePending, ExpiresAt: ref.Add(10 * time.Minute), Interval: 5,
	}
}

func samplePushed(h string) oauth.PushedRequest {
	return oauth.PushedRequest{
		URIHash: h, ClientID: "client-a", RedirectURI: "https://client.example/callback",
		Scope: "read", State: "s", CodeChallenge: "challenge", Nonce: "n", AuthorizationDetails: `[{"type":"openid"}]`, Prompt: "none", MaxAge: 3600, HasMaxAge: true, ResponseMode: "form_post", ACRValues: "urn:example:acr:basic urn:mace:incommon:iap:silver", ExpiresAt: ref.Add(time.Minute),
	}
}

func testDeviceCodes(t *testing.T, f Factory) {
	ctx := context.Background()

	t.Run("create and read back round-trips", func(t *testing.T) {
		s := newStore(t, f)
		want := sampleDevice("d1", "u1")
		mustNoErr(t, s.DeviceCodes().Create(ctx, want), "create")
		got, err := s.DeviceCodes().GetByHash(ctx, "d1")
		mustNoErr(t, err, "get")
		if got.UserCodeHash != "u1" || got.ClientID != "client-dev" || got.Scope != "read" ||
			got.Status != oauth.DevicePending || got.Interval != 5 || !got.ExpiresAt.Equal(want.ExpiresAt) || !got.LastPoll.IsZero() {
			t.Fatalf("mismatch: %+v", got)
		}
	})

	t.Run("read by user code hash is read-only", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d1", "u1")), "create")
		got, err := s.DeviceCodes().GetByUserCodeHash(ctx, "u1")
		mustNoErr(t, err, "get by user code")
		if got.DeviceCodeHash != "d1" || got.Status != oauth.DevicePending {
			t.Fatalf("mismatch: %+v", got)
		}
		again, err := s.DeviceCodes().GetByUserCodeHash(ctx, "u1")
		mustNoErr(t, err, "get again")
		if again.Status != oauth.DevicePending {
			t.Fatalf("lookup changed state: %+v", again)
		}
		_, err = s.DeviceCodes().GetByUserCodeHash(ctx, "d1")
		wantErr(t, err, oauth.ErrNotFound, "device hash is not a user code hash")
	})

	t.Run("unknown hash is not found", func(t *testing.T) {
		s := newStore(t, f)
		_, err := s.DeviceCodes().GetByHash(ctx, "nope")
		wantErr(t, err, oauth.ErrNotFound, "get")
		_, err = s.DeviceCodes().GetByUserCodeHash(ctx, "nope")
		wantErr(t, err, oauth.ErrNotFound, "get by user code")
		_, err = s.DeviceCodes().Decide(ctx, "nope", oauth.DeviceApproved, "user-1")
		wantErr(t, err, oauth.ErrNotFound, "decide")
		_, err = s.DeviceCodes().Consume(ctx, "nope", ref)
		wantErr(t, err, oauth.ErrNotFound, "consume")
	})

	t.Run("duplicate device or user code conflicts", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d1", "u1")), "create")
		wantErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d1", "u2")), oauth.ErrConflict, "dup device code")
		wantErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d2", "u1")), oauth.ErrConflict, "dup user code")
	})

	t.Run("decide latches once", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d1", "u1")), "create")
		got, err := s.DeviceCodes().Decide(ctx, "u1", oauth.DeviceApproved, "user-1")
		mustNoErr(t, err, "decide")
		if got.Status != oauth.DeviceApproved || got.UserID != "user-1" {
			t.Fatalf("decided record: %+v", got)
		}
		// A second decision, in either direction, is refused and changes nothing.
		_, err = s.DeviceCodes().Decide(ctx, "u1", oauth.DeviceDenied, "user-2")
		wantErr(t, err, oauth.ErrAlreadyConsumed, "second decide")
		again, err := s.DeviceCodes().GetByHash(ctx, "d1")
		mustNoErr(t, err, "get")
		if again.Status != oauth.DeviceApproved || again.UserID != "user-1" {
			t.Fatalf("decision was overwritten: %+v", again)
		}
	})

	t.Run("exactly one concurrent decide wins", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d1", "u1")), "create")
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.DeviceCodes().Decide(ctx, "u1", oauth.DeviceApproved, "user-1"); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("%d winners, want exactly 1", wins.Load())
		}
	})

	t.Run("consume needs approval and is single use", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d1", "u1")), "create")
		_, err := s.DeviceCodes().Consume(ctx, "d1", ref)
		wantErr(t, err, oauth.ErrAlreadyConsumed, "consume while pending")
		_, err = s.DeviceCodes().Decide(ctx, "u1", oauth.DeviceApproved, "user-1")
		mustNoErr(t, err, "approve")
		got, err := s.DeviceCodes().Consume(ctx, "d1", ref)
		mustNoErr(t, err, "consume")
		if got.UserID != "user-1" {
			t.Fatalf("consumed record: %+v", got)
		}
		_, err = s.DeviceCodes().Consume(ctx, "d1", ref)
		wantErr(t, err, oauth.ErrAlreadyConsumed, "second consume")
	})

	t.Run("a denied authorization can never be consumed", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d1", "u1")), "create")
		_, err := s.DeviceCodes().Decide(ctx, "u1", oauth.DeviceDenied, "user-1")
		mustNoErr(t, err, "deny")
		_, err = s.DeviceCodes().Consume(ctx, "d1", ref)
		wantErr(t, err, oauth.ErrAlreadyConsumed, "consume denied")
	})

	t.Run("record poll persists time and interval", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.DeviceCodes().Create(ctx, sampleDevice("d1", "u1")), "create")
		mustNoErr(t, s.DeviceCodes().RecordPoll(ctx, "d1", ref, 10), "record")
		got, err := s.DeviceCodes().GetByHash(ctx, "d1")
		mustNoErr(t, err, "get")
		if got.Interval != 10 || !got.LastPoll.Equal(ref) {
			t.Fatalf("poll state: %+v", got)
		}
	})
}

func testPushedRequests(t *testing.T, f Factory) {
	ctx := context.Background()

	t.Run("create and read back round-trips", func(t *testing.T) {
		s := newStore(t, f)
		want := samplePushed("p1")
		mustNoErr(t, s.PushedRequests().Create(ctx, want), "create")
		got, err := s.PushedRequests().GetByHash(ctx, "p1")
		mustNoErr(t, err, "get")
		if got.ClientID != want.ClientID || got.RedirectURI != want.RedirectURI || got.Scope != want.Scope ||
			got.State != want.State || got.CodeChallenge != want.CodeChallenge || got.Nonce != want.Nonce ||
			got.AuthorizationDetails != want.AuthorizationDetails || got.Prompt != want.Prompt || got.MaxAge != want.MaxAge || got.HasMaxAge != want.HasMaxAge || got.ResponseMode != want.ResponseMode || got.ACRValues != want.ACRValues || !got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Fatalf("mismatch: %+v", got)
		}
	})

	t.Run("unknown hash is not found", func(t *testing.T) {
		s := newStore(t, f)
		_, err := s.PushedRequests().GetByHash(ctx, "nope")
		wantErr(t, err, oauth.ErrNotFound, "get")
		_, err = s.PushedRequests().Consume(ctx, "nope", ref)
		wantErr(t, err, oauth.ErrNotFound, "consume")
	})

	t.Run("duplicate hash conflicts", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.PushedRequests().Create(ctx, samplePushed("p1")), "create")
		wantErr(t, s.PushedRequests().Create(ctx, samplePushed("p1")), oauth.ErrConflict, "duplicate")
	})

	t.Run("consume is single use and hides the request afterwards", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.PushedRequests().Create(ctx, samplePushed("p1")), "create")
		_, err := s.PushedRequests().Consume(ctx, "p1", ref)
		mustNoErr(t, err, "first consume")
		_, err = s.PushedRequests().Consume(ctx, "p1", ref)
		wantErr(t, err, oauth.ErrAlreadyConsumed, "second consume")
		_, err = s.PushedRequests().GetByHash(ctx, "p1")
		wantErr(t, err, oauth.ErrNotFound, "get after consume")
	})

	t.Run("exactly one concurrent consume wins", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.PushedRequests().Create(ctx, samplePushed("p1")), "create")
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.PushedRequests().Consume(ctx, "p1", ref); err == nil {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("%d winners, want exactly 1", wins.Load())
		}
	})

	t.Run("step-up acr columns round trip on users and codes", func(t *testing.T) {
		s := newStore(t, f)
		// users.acr_levels: the allowed ACR set a login may select from.
		u := sampleUser("u-acr", "carol")
		u.ACRLevels = []string{"urn:example:acr:basic", "urn:mace:incommon:iap:silver"}
		mustNoErr(t, s.Users().Create(ctx, u), "create user")
		got, err := s.Users().GetByUsername(ctx, "carol")
		mustNoErr(t, err, "get user")
		if !equalStrings(got.ACRLevels, u.ACRLevels) {
			t.Fatalf("acr levels = %v, want %v", got.ACRLevels, u.ACRLevels)
		}
		// auth_codes.acr: copied from the session at issuance, empty means none.
		c := sampleCode("acr-hash")
		c.ACR = "urn:mace:incommon:iap:silver"
		mustNoErr(t, s.AuthCodes().Create(ctx, c), "create code")
		code, err := s.AuthCodes().Consume(ctx, "acr-hash", ref)
		mustNoErr(t, err, "consume code")
		if code.ACR != c.ACR {
			t.Fatalf("code acr = %q, want %q", code.ACR, c.ACR)
		}
		mustNoErr(t, s.AuthCodes().Create(ctx, sampleCode("acr-legacy")), "create legacy code")
		code, err = s.AuthCodes().Consume(ctx, "acr-legacy", ref)
		mustNoErr(t, err, "consume legacy code")
		if code.ACR != "" {
			t.Fatalf("legacy code acr = %q, want empty (none)", code.ACR)
		}

		// refresh_tokens.acr/auth_time: carried unchanged along a rotation
		// family so a refreshed access token keeps its step-up claims.
		rt := sampleRefresh("rt-acr", "fam-acr")
		rt.ACR = "urn:mace:incommon:iap:silver"
		rt.AuthTime = ref.Add(-time.Minute)
		mustNoErr(t, s.RefreshTokens().Create(ctx, rt), "create refresh")
		gotRT, err := s.RefreshTokens().GetByHash(ctx, "rt-acr")
		mustNoErr(t, err, "get refresh")
		if gotRT.ACR != rt.ACR || !gotRT.AuthTime.Equal(rt.AuthTime) {
			t.Fatalf("refresh acr=%q auth_time=%v, want %q %v", gotRT.ACR, gotRT.AuthTime, rt.ACR, rt.AuthTime)
		}
		rotRT, err := s.RefreshTokens().Rotate(ctx, "rt-acr", ref)
		mustNoErr(t, err, "rotate refresh")
		if rotRT.ACR != rt.ACR || !rotRT.AuthTime.Equal(rt.AuthTime) {
			t.Fatalf("rotated refresh acr=%q auth_time=%v, want %q %v", rotRT.ACR, rotRT.AuthTime, rt.ACR, rt.AuthTime)
		}
	})
}

func testApprovals(t *testing.T, f Factory) {
	ctx := context.Background()

	t.Run("unknown pair is not found", func(t *testing.T) {
		s := newStore(t, f)
		_, err := s.Approvals().Get(ctx, "user-1", "client-a")
		wantErr(t, err, oauth.ErrNotFound, "get missing")
	})

	t.Run("put and read back round-trips", func(t *testing.T) {
		s := newStore(t, f)
		want := oauth.Approval{UserID: "user-1", ClientID: "client-a", Scopes: []string{"openid", "read"}, GrantedAt: ref}
		mustNoErr(t, s.Approvals().Put(ctx, want), "put")
		got, err := s.Approvals().Get(ctx, "user-1", "client-a")
		mustNoErr(t, err, "get")
		if got.UserID != want.UserID || got.ClientID != want.ClientID || !equalStrings(got.Scopes, want.Scopes) || !got.GrantedAt.Equal(ref) {
			t.Fatalf("approval mismatch\n got: %+v\nwant: %+v", got, want)
		}
	})

	t.Run("approvals are per user and per client", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.Approvals().Put(ctx, oauth.Approval{UserID: "user-1", ClientID: "client-a", Scopes: []string{"read"}, GrantedAt: ref}), "put")
		_, err := s.Approvals().Get(ctx, "user-2", "client-a")
		wantErr(t, err, oauth.ErrNotFound, "other user")
		_, err = s.Approvals().Get(ctx, "user-1", "client-b")
		wantErr(t, err, oauth.ErrNotFound, "other client")
	})

	t.Run("put replaces the earlier row", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.Approvals().Put(ctx, oauth.Approval{UserID: "user-1", ClientID: "client-a", Scopes: []string{"read", "write"}, GrantedAt: ref}), "put")
		mustNoErr(t, s.Approvals().Put(ctx, oauth.Approval{UserID: "user-1", ClientID: "client-a", Scopes: []string{"read"}, GrantedAt: ref}), "replace")
		got, err := s.Approvals().Get(ctx, "user-1", "client-a")
		mustNoErr(t, err, "get")
		if !equalStrings(got.Scopes, []string{"read"}) {
			t.Fatalf("scopes = %v, want [read]", got.Scopes)
		}
	})
}
