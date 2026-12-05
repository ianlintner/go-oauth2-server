package session_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/session"
)

// The public OIDC sid is a fresh random id stored on the record. It must be
// stable for the life of the session, unique across sessions, and neither
// equal to nor derivable from the secret carried in the cookie.
func TestPublicSIDIsStableUniqueAndIndependentOfCookie(t *testing.T) {
	clk := &fixedClock{t: currentClock}
	m1 := newManager(t, clk, true)
	m2 := newManager(t, clk, true)

	c1 := issue(t, m1, "alice")
	c2 := issue(t, m1, "alice")
	c3 := issue(t, m2, "bob")

	i1, ok := m1.Lookup(request(c1))
	if !ok {
		t.Fatal("session 1 not live")
	}
	i1again, ok := m1.Lookup(request(c1))
	if !ok || i1again.PublicID != i1.PublicID {
		t.Fatalf("sid not stable within session: %q vs %q", i1.PublicID, i1again.PublicID)
	}
	i2, ok := m1.Lookup(request(c2))
	if !ok || i2.PublicID == i1.PublicID {
		t.Fatalf("sid reused across sessions: %q vs %q", i1.PublicID, i2.PublicID)
	}
	i3, ok := m2.Lookup(request(c3))
	if !ok || i3.PublicID == i1.PublicID {
		t.Fatalf("sid reused across managers: %q vs %q", i1.PublicID, i3.PublicID)
	}
	for _, info := range []session.Info{i1, i2, i3} {
		if len(info.PublicID) < 22 { // >=128 bits in base64url
			t.Fatalf("public sid too short: %q", info.PublicID)
		}
	}
	for _, c := range []*http.Cookie{c1, c2, c3} {
		if c.Value == i1.PublicID {
			t.Fatal("public sid equals cookie value")
		}
		sum := sha256.Sum256([]byte(c.Value))
		hashes := []string{
			base64.RawURLEncoding.EncodeToString(sum[:]),
			base64.URLEncoding.EncodeToString(sum[:]),
		}
		for _, h := range hashes {
			if h == i1.PublicID {
				t.Fatal("public sid is a hash of the cookie value")
			}
		}
	}
}

// A copied cookie stays signed after End or RevokeAllForUser, but the session
// is no longer live: RecordClient must refuse to attach an RP to a dead login.
func TestRecordClientRejectsRevokedSessionCookieCopy(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	c := issue(t, m, "alice")
	if err := m.RecordClient(context.Background(), request(c), "client-a"); err != nil {
		t.Fatalf("RecordClient on live session: %v", err)
	}
	if err := m.End(httptest.NewRecorder(), request(c)); err != nil {
		t.Fatalf("End: %v", err)
	}
	if err := m.RecordClient(context.Background(), request(c), "client-b"); err == nil {
		t.Fatal("RecordClient accepted a revoked session's cookie")
	}
}

var currentClock = time.Date(2026, time.November, 1, 12, 0, 0, 0, time.UTC)

func TestIssueRecordsClientIDs(t *testing.T) {
	clk := &fixedClock{t: currentClock}
	m := newManager(t, clk, true)
	c := issue(t, m, "alice")
	info, ok := m.Lookup(request(c))
	if !ok {
		t.Fatal("no live session")
	}
	if err := m.RecordClient(context.Background(), request(c), "client-a"); err != nil {
		t.Fatalf("RecordClient: %v", err)
	}
	if err := m.RecordClient(context.Background(), request(c), "client-a"); err != nil {
		t.Fatalf("RecordClient again: %v", err)
	}
	updated, ok := m.Lookup(request(c))
	if !ok || len(updated.ClientIDs) != 1 || updated.ClientIDs[0] != "client-a" {
		t.Fatalf("client ids = %+v, ok %v", updated.ClientIDs, ok)
	}
	if info.PublicID != updated.PublicID {
		t.Fatal("public sid changed when a client was recorded")
	}
}

func TestRecordClientRejectsRevokedSession(t *testing.T) {
	clk := &fixedClock{t: currentClock}
	m := newManager(t, clk, true)
	c := issue(t, m, "alice")
	req := request(c)

	if err := m.End(httptest.NewRecorder(), req); err != nil {
		t.Fatalf("End: %v", err)
	}
	if err := m.RecordClient(context.Background(), req, "client-a"); err == nil {
		t.Fatal("RecordClient accepted a revoked session")
	}
}
