package storagetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// testReauth exercises the single-use re-authentication binding store: the
// binding that oversaw a max_age re-authentication may mint at most one code,
// so consuming the same hash twice returns ErrAlreadyConsumed. An expired
// entry may be burned again.
func testReauth(t *testing.T, f Factory) {
	t.Helper()
	ctx := context.Background()
	s := newStore(t, f)
	defer func() { _ = s.Close() }()

	expires := ref.Add(15 * time.Minute)
	if err := s.Reauths().ConsumeReauth(ctx, "binding-1", ref, expires); err != nil {
		t.Fatal(err)
	}
	if err := s.Reauths().ConsumeReauth(ctx, "binding-1", ref, expires); !errors.Is(err, oauth.ErrAlreadyConsumed) {
		t.Fatalf("replay error = %v, want ErrAlreadyConsumed", err)
	}
	// A different binding is independent.
	if err := s.Reauths().ConsumeReauth(ctx, "binding-2", ref, expires); err != nil {
		t.Fatal(err)
	}
	// An expired entry may be claimed again.
	if err := s.Reauths().ConsumeReauth(ctx, "binding-3", ref, ref.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.Reauths().ConsumeReauth(ctx, "binding-3", ref, expires); err != nil {
		t.Fatalf("expired entry blocked a fresh claim: %v", err)
	}

	// Concurrent claims of the same binding: exactly one succeeds, so two
	// simultaneous submissions cannot both mint a code.
	const n = 16
	results := make(chan error, n)
	for range n {
		go func() {
			results <- s.Reauths().ConsumeReauth(ctx, "binding-race", ref, expires)
		}()
	}
	var wins int
	for range n {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, oauth.ErrAlreadyConsumed) {
			t.Fatalf("concurrent consume returned %v, want nil or ErrAlreadyConsumed", err)
		}
	}
	if wins != 1 {
		t.Fatalf("concurrent consume wins = %d, want exactly 1", wins)
	}
}
