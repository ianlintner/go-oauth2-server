package storagetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

func sampleSession(id, username string) oauth.Session {
	return oauth.Session{ID: id, Username: username, PublicID: "public-" + id, ExpiresAt: ref.Add(8 * time.Hour), AuthTime: ref}
}

func testSessions(t *testing.T, f Factory) {
	ctx := context.Background()

	t.Run("a created session is active for its user until expiry", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.Sessions().Create(ctx, sampleSession("s1", "alice")), "create")
		ok, err := s.Sessions().Active(ctx, "s1", "alice", ref)
		mustNoErr(t, err, "active")
		if !ok {
			t.Fatal("fresh session must be active")
		}
		ok, err = s.Sessions().Active(ctx, "s1", "alice", ref.Add(8*time.Hour))
		mustNoErr(t, err, "active at expiry")
		if ok {
			t.Fatal("session must not be active at its expiry")
		}
	})

	t.Run("public sid and client ids round trip and are independent of the record id", func(t *testing.T) {
		s := newStore(t, f)
		sess := sampleSession("s1", "alice")
		sess.PublicID = "public-sid-xyz"
		mustNoErr(t, s.Sessions().Create(ctx, sess), "create")
		got, err := s.Sessions().Get(ctx, "s1")
		mustNoErr(t, err, "get")
		if got.PublicID != sess.PublicID || got.ID != "s1" {
			t.Fatalf("session = %+v, want public sid %q", got, sess.PublicID)
		}
		mustNoErr(t, s.Sessions().RecordClient(ctx, "s1", "client-a", ref), "record client-a")
		mustNoErr(t, s.Sessions().RecordClient(ctx, "s1", "client-b", ref), "record client-b")
		mustNoErr(t, s.Sessions().RecordClient(ctx, "s1", "client-a", ref.Add(time.Minute)), "record again")
		got, err = s.Sessions().Get(ctx, "s1")
		mustNoErr(t, err, "get after record")
		if !equalStrings(got.ClientIDs, []string{"client-a", "client-b"}) {
			t.Fatalf("client ids = %v, want [client-a client-b]", got.ClientIDs)
		}
		if _, err := s.Sessions().Get(ctx, "unknown"); !errors.Is(err, oauth.ErrNotFound) {
			t.Fatalf("get unknown err = %v, want ErrNotFound", err)
		}
		if err := s.Sessions().RecordClient(ctx, "unknown", "client-a", ref); !errors.Is(err, oauth.ErrNotFound) {
			t.Fatalf("record on unknown session err = %v, want ErrNotFound", err)
		}
	})

	t.Run("auth time round trips and zero means unknown", func(t *testing.T) {
		s := newStore(t, f)
		sess := sampleSession("s1", "alice")
		sess.AuthTime = ref.Add(-time.Minute)
		mustNoErr(t, s.Sessions().Create(ctx, sess), "create")
		got, err := s.Sessions().Get(ctx, "s1")
		mustNoErr(t, err, "get")
		if !got.AuthTime.Equal(sess.AuthTime) {
			t.Fatalf("auth time = %v, want %v", got.AuthTime, sess.AuthTime)
		}
		// A session recorded before auth-time tracking (column default 0)
		// reads back as the zero time, i.e. unknown.
		mustNoErr(t, s.Sessions().Create(ctx, oauth.Session{ID: "s2", Username: "alice", PublicID: "p2", ExpiresAt: ref.Add(time.Hour)}), "create legacy")
		got, err = s.Sessions().Get(ctx, "s2")
		mustNoErr(t, err, "get legacy")
		if !got.AuthTime.IsZero() {
			t.Fatalf("legacy auth time = %v, want zero (unknown)", got.AuthTime)
		}
	})

	t.Run("acr round trips and empty means none", func(t *testing.T) {
		s := newStore(t, f)
		sess := sampleSession("s1", "alice")
		sess.ACR = "urn:example:acr:silver"
		mustNoErr(t, s.Sessions().Create(ctx, sess), "create")
		got, err := s.Sessions().Get(ctx, "s1")
		mustNoErr(t, err, "get")
		if got.ACR != sess.ACR {
			t.Fatalf("acr = %q, want %q", got.ACR, sess.ACR)
		}
		// A session recorded before ACR tracking (column default '') reads
		// back as empty, i.e. no ACR.
		mustNoErr(t, s.Sessions().Create(ctx, oauth.Session{ID: "s2", Username: "alice", PublicID: "p2", ExpiresAt: ref.Add(time.Hour)}), "create legacy")
		got, err = s.Sessions().Get(ctx, "s2")
		mustNoErr(t, err, "get legacy")
		if got.ACR != "" {
			t.Fatalf("legacy acr = %q, want empty (none)", got.ACR)
		}
	})

	t.Run("unknown id or another username is not active", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.Sessions().Create(ctx, sampleSession("s1", "alice")), "create")
		for _, c := range []struct{ id, user string }{{"nope", "alice"}, {"s1", "bob"}} {
			ok, err := s.Sessions().Active(ctx, c.id, c.user, ref)
			mustNoErr(t, err, "active")
			if ok {
				t.Fatalf("%+v must not be active", c)
			}
		}
	})

	t.Run("duplicate id conflicts", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.Sessions().Create(ctx, sampleSession("s1", "alice")), "create")
		wantErr(t, s.Sessions().Create(ctx, sampleSession("s1", "bob")), oauth.ErrConflict, "duplicate")
	})

	t.Run("revoke ends one session, is idempotent and tolerates unknown ids", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.Sessions().Create(ctx, sampleSession("s1", "alice")), "create s1")
		mustNoErr(t, s.Sessions().Create(ctx, sampleSession("s2", "alice")), "create s2")
		mustNoErr(t, s.Sessions().Revoke(ctx, "s1", ref), "revoke")
		mustNoErr(t, s.Sessions().Revoke(ctx, "s1", ref), "revoke again")
		mustNoErr(t, s.Sessions().Revoke(ctx, "unknown", ref), "revoke unknown")
		if ok, _ := s.Sessions().Active(ctx, "s1", "alice", ref); ok {
			t.Fatal("revoked session must not be active")
		}
		if ok, _ := s.Sessions().Active(ctx, "s2", "alice", ref); !ok {
			t.Fatal("revoking one session must not end another")
		}
	})

	t.Run("revoke all ends every session of the user only", func(t *testing.T) {
		s := newStore(t, f)
		mustNoErr(t, s.Sessions().Create(ctx, sampleSession("a1", "alice")), "create a1")
		mustNoErr(t, s.Sessions().Create(ctx, sampleSession("a2", "alice")), "create a2")
		mustNoErr(t, s.Sessions().Create(ctx, sampleSession("b1", "bob")), "create b1")
		mustNoErr(t, s.Sessions().RevokeAllForUser(ctx, "alice", ref), "revoke all")
		for _, id := range []string{"a1", "a2"} {
			if ok, _ := s.Sessions().Active(ctx, id, "alice", ref); ok {
				t.Fatalf("%s must be revoked", id)
			}
		}
		if ok, _ := s.Sessions().Active(ctx, "b1", "bob", ref); !ok {
			t.Fatal("another user's session must survive")
		}
	})

	t.Run("latest step-up picks highest assurance, not newest", func(t *testing.T) {
		s := newStore(t, f)
		acrLevels := []string{"urn:example:acr:basic", "urn:mace:incommon:iap:silver"}
		mk := func(id, acr string, at time.Time) {
			mustNoErr(t, s.Sessions().Create(ctx, oauth.Session{ID: id, Username: "alice", PublicID: "public-" + id, ExpiresAt: ref.Add(8 * time.Hour), AuthTime: at, ACR: acr}), "create "+id)
		}
		// No live session records a listed acr -> ok=false.
		acr, _, ok, err := s.Sessions().LatestStepUpForUser(ctx, "alice", acrLevels, ref)
		mustNoErr(t, err, "empty")
		if ok {
			t.Fatal("expected ok=false with no live sessions")
		}
		// A newer basic session must not outrank an older silver one.
		mk("silver", "urn:mace:incommon:iap:silver", ref.Add(-time.Hour))
		mk("basic", "urn:example:acr:basic", ref)
		acr, gotAt, ok, err := s.Sessions().LatestStepUpForUser(ctx, "alice", acrLevels, ref)
		mustNoErr(t, err, "select")
		if !ok || acr != "urn:mace:incommon:iap:silver" {
			t.Fatalf("acr = %q ok=%v, want silver", acr, ok)
		}
		if !gotAt.Equal(ref.Add(-time.Hour)) {
			t.Fatalf("auth_time = %v, want the silver session's auth_time", gotAt)
		}
		// Revoked sessions are excluded, leaving the lower basic session.
		mustNoErr(t, s.Sessions().Revoke(ctx, "silver", ref), "revoke silver")
		acr, _, ok, err = s.Sessions().LatestStepUpForUser(ctx, "alice", acrLevels, ref)
		mustNoErr(t, err, "after revoke")
		if !ok || acr != "urn:example:acr:basic" {
			t.Fatalf("acr = %q ok=%v, want basic after silver revoked", acr, ok)
		}
		// A live session with only an empty/unlisted acr is never selected.
		mustNoErr(t, s.Sessions().Revoke(ctx, "basic", ref), "revoke basic")
		mk("legacy", "", ref)
		acr, _, ok, err = s.Sessions().LatestStepUpForUser(ctx, "alice", acrLevels, ref)
		mustNoErr(t, err, "empty-acr only")
		if ok {
			t.Fatalf("expected ok=false for empty acr, got acr=%q", acr)
		}
	})
}
