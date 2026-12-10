package social_test

import (
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/social"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

const testKey = "test-key-" + "0123456789abcdef" + "-only"

func TestStateRoundTripAndTamperDetection(t *testing.T) {
	c := social.NewCodec([]byte(testKey), time.Minute)
	st, err := c.Issue("google", "/profile")
	if err != nil {
		t.Fatal(err)
	}
	if st.State == "" || len(st.State) < 32 {
		t.Fatalf("state too short: %q", st.State)
	}
	if st.Verifier == "" || st.Provider != "google" {
		t.Fatalf("bad state: %+v", st)
	}
	cookie, err := st.Seal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Open(cookie)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got.State != st.State || got.Verifier != st.Verifier || got.Provider != "google" || got.ReturnTo != "/profile" {
		t.Fatalf("round trip mismatch: %+v vs %+v", got, st)
	}
	if _, err := c.Open(cookie + "x"); err == nil {
		t.Fatal("tampered cookie accepted")
	}
}

func TestStateSingleUse(t *testing.T) {
	c := social.NewCodec([]byte(testKey), time.Minute)
	st, err := c.Issue("google", "/profile")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := st.Seal()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Consume(cookie); err != nil {
		t.Fatalf("first Consume: %v", err)
	}
	if err := c.Consume(cookie); err != social.ErrStateConsumed {
		t.Fatalf("second Consume = %v, want ErrStateConsumed", err)
	}
}

// Single-use state must survive a restart / hold across replicas: two Codec
// instances sharing the database-backed replay store reject the second use.
func TestStateSingleUseAcrossCodecs(t *testing.T) {
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	a := social.NewCodec([]byte(testKey), time.Minute)
	b := social.NewCodec([]byte(testKey), time.Minute)
	a.Replay, b.Replay = st.JWTReplays(), st.JWTReplays()
	issued, err := a.Issue("google", "")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := issued.Seal()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Consume(cookie); err != nil {
		t.Fatalf("first Consume: %v", err)
	}
	if err := b.Consume(cookie); err != social.ErrStateConsumed {
		t.Fatalf("second Codec Consume = %v, want ErrStateConsumed", err)
	}
}

func TestStateExpiry(t *testing.T) {
	c := social.NewCodec([]byte(testKey), time.Millisecond)
	st, err := c.Issue("google", "/profile")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	sealed, err := st.Seal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(sealed); err != social.ErrInvalidState {
		t.Fatalf("expired state accepted: %v", err)
	}
}

func TestSafeReturnTo(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"/profile", "/profile"},
		{"https://attacker.example/", "/"},
		{"//attacker.example", "/"},
		{`/\\attacker.example`, "/"},
		{"/%2fattacker.example", "/"},
		{"/%5cattacker.example", "/"},
		{"/%2Fattacker.example", "/"},
		{"/%5Cattacker.example", "/"},
		{"/ok\r\nX: y", "/"},
		{"", "/"},
	} {
		if got := social.SafeReturnTo(tc.in); got != tc.want {
			t.Errorf("SafeReturnTo(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
