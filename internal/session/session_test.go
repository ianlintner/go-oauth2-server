package session_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/session"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

type fixedClock struct{ t time.Time }

func (c *fixedClock) Now() time.Time { return c.t }

const testKey = "0123456789abcdef0123456789abcdef"

func newStore(t *testing.T) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(sqlite.MemoryDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newManager(t *testing.T, clk *fixedClock, secure bool) *session.Manager {
	t.Helper()
	m, err := session.New([]byte(testKey), clk, secure, newStore(t).Sessions())
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func issue(t *testing.T, m *session.Manager, user string) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	if _, err := m.Issue(context.Background(), rec, user, "pw-hash"); err != nil {
		t.Fatal(err)
	}
	cs := rec.Result().Cookies()
	if len(cs) != 1 {
		t.Fatalf("Issue set %d cookies, want 1", len(cs))
	}
	return cs[0]
}

func request(c *http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if c != nil {
		r.AddCookie(c)
	}
	return r
}

func TestRoundTrip(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	c := issue(t, m, "alice|with|pipes")

	got, ok := m.Username(request(c))
	if !ok || got != "alice|with|pipes" {
		t.Fatalf("Username = %q, %v", got, ok)
	}
}

func TestCookieAttributes(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	c := issue(t, newManager(t, clk, true), "alice")
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode || c.Path != "/" {
		t.Fatalf("cookie attrs = %+v, want HttpOnly Secure SameSite=Lax Path=/", c)
	}
	if insecure := issue(t, newManager(t, clk, false), "alice"); insecure.Secure {
		t.Fatal("Secure must follow the configuration")
	}
}

func TestRejectsMissingTamperedAndForeignCookies(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	good := issue(t, m, "alice")

	if _, ok := m.Username(request(nil)); ok {
		t.Fatal("no cookie must not authenticate")
	}

	payload, mac, _ := strings.Cut(good.Value, ".")
	forged := []string{
		"",
		"nodot",
		payload + ".",
		"." + mac,
		payload + "." + strings.ToUpper(mac),
		payload[:len(payload)-1] + "A." + mac,
		payload + "." + mac[:len(mac)-1],
	}
	for _, v := range forged {
		c := &http.Cookie{Name: good.Name, Value: v}
		if _, ok := m.Username(request(c)); ok {
			t.Errorf("forged cookie %q authenticated", v)
		}
	}

	other, err := session.New([]byte("ffffffffffffffffffffffffffffffff"), clk, true, newStore(t).Sessions())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := other.Username(request(good)); ok {
		t.Fatal("a cookie signed with another secret must not authenticate")
	}
}

func TestExpires(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	c := issue(t, m, "alice")

	clk.t = clk.t.Add(session.TTL - time.Second)
	if _, ok := m.Username(request(c)); !ok {
		t.Fatal("session must still be valid just before expiry")
	}
	clk.t = clk.t.Add(2 * time.Second)
	if _, ok := m.Username(request(c)); ok {
		t.Fatal("session must expire")
	}
}

func TestNewRejectsShortKey(t *testing.T) {
	if _, err := session.New([]byte("short"), &fixedClock{}, true, newStore(t).Sessions()); err == nil {
		t.Fatal("a short key must be refused")
	}
}

func TestNewRequiresAStore(t *testing.T) {
	if _, err := session.New([]byte(testKey), &fixedClock{}, true, nil); err == nil {
		t.Fatal("a nil store must be refused")
	}
}

func TestFormTokenBindsSessionPurposeAndExpiry(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	req := request(issue(t, m, "alice"))

	tok, ok := m.FormToken(req, "p1")
	if !ok || tok == "" {
		t.Fatal("no token for a signed-in request")
	}
	if !m.VerifyFormToken(req, "p1", tok) {
		t.Fatal("fresh token must verify")
	}
	if m.VerifyFormToken(req, "p2", tok) {
		t.Fatal("token must not verify for another purpose")
	}
	if m.VerifyFormToken(req, "p1", tok+"x") || m.VerifyFormToken(req, "p1", "") {
		t.Fatal("altered or empty token must not verify")
	}
	clk.t = clk.t.Add(time.Second)
	otherReq := request(issue(t, m, "alice"))
	if m.VerifyFormToken(otherReq, "p1", tok) {
		t.Fatal("token must not verify under another session cookie")
	}
	if _, ok := m.FormToken(httptest.NewRequest("GET", "/", nil), "p1"); ok {
		t.Fatal("no session, no token")
	}
	clk.t = clk.t.Add(session.FormTokenTTL)
	if m.VerifyFormToken(req, "p1", tok) {
		t.Fatal("token must expire")
	}
}

func TestEndRevokesTheSessionServerSide(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	c := issue(t, m, "alice")
	if _, ok := m.Username(request(c)); !ok {
		t.Fatal("fresh session must be live")
	}

	if err := m.End(httptest.NewRecorder(), request(c)); err != nil {
		t.Fatal(err)
	}
	// A copy of the cookie value must stop working, not just the browser's.
	if _, ok := m.Username(request(c)); ok {
		t.Fatal("an ended session must not authenticate")
	}
	if _, ok := m.FormToken(request(c), "p"); ok {
		t.Fatal("an ended session must not mint form tokens")
	}
}

func TestEndClearsTheCookieWithTheAttributesItWasSetWith(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	for _, secure := range []bool{true, false} {
		m := newManager(t, clk, secure)
		set := issue(t, m, "alice")
		rec := httptest.NewRecorder()
		if err := m.End(rec, request(set)); err != nil {
			t.Fatal(err)
		}
		cs := rec.Result().Cookies()
		if len(cs) != 1 {
			t.Fatalf("End set %d cookies, want 1", len(cs))
		}
		c := cs[0]
		if c.Name != set.Name || c.Path != set.Path || c.Secure != set.Secure || c.Value != "" || c.MaxAge >= 0 {
			t.Fatalf("clearing cookie %+v does not match set cookie %+v", c, set)
		}
	}
}

func TestEndWithoutASessionStillClearsAndSucceeds(t *testing.T) {
	m := newManager(t, &fixedClock{t: time.Unix(1_700_000_000, 0)}, true)
	rec := httptest.NewRecorder()
	if err := m.End(rec, request(nil)); err != nil {
		t.Fatal(err)
	}
	if len(rec.Result().Cookies()) != 1 {
		t.Fatal("logout without a session must still emit the clearing cookie")
	}
}

func TestRevokeAllForUserEndsEverySessionOfThatUserOnly(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	a1, a2, b := issue(t, m, "alice"), issue(t, m, "alice"), issue(t, m, "bob")
	if err := m.RevokeAllForUser(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*http.Cookie{a1, a2} {
		if _, ok := m.Username(request(c)); ok {
			t.Fatal("every session of the user must end")
		}
	}
	if _, ok := m.Username(request(b)); !ok {
		t.Fatal("another user's session must survive")
	}
}

func TestSignedCookieWithoutAServerRecordIsRefused(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	c := issue(t, newManager(t, clk, true), "alice")
	// Same key, different (empty) store: a validly signed cookie with no
	// server-side record must not authenticate.
	if _, ok := newManager(t, clk, true).Username(request(c)); ok {
		t.Fatal("a valid signature alone must not authenticate")
	}
}

func TestIssueRecordsAuthTimeFromTheInjectedClock(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	c := issue(t, m, "alice")

	info, ok := m.Lookup(request(c))
	if !ok {
		t.Fatal("no session")
	}
	if !info.AuthTime.Equal(clk.t) {
		t.Fatalf("AuthTime = %v, want the injected clock's now %v", info.AuthTime, clk.t)
	}
}

func TestCredentialCurrentTracksThePasswordHash(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	info, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no session")
	}
	if !m.CredentialCurrent(info, "pw-hash") {
		t.Fatal("session must match the hash it was issued under")
	}
	if m.CredentialCurrent(info, "new-pw-hash") {
		t.Fatal("session must not match a changed credential")
	}
}

func TestReauthProofRoundTripAndTamper(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)

	nonce, reqID, ok := m.ParseReauthProof(m.ReauthProof("req-a"))
	if !ok || nonce == "" || reqID != "req-a" {
		t.Fatalf("proof did not parse to the nonce and request id: %q %q ok=%v", nonce, reqID, ok)
	}
	// Two distinct demands carry distinct nonces (never a clock value).
	if a, _, _ := m.ParseReauthProof(m.ReauthProof("req-a")); a == nonce {
		t.Fatal("two demands produced the same nonce")
	}
	// A forged or truncated token never verifies.
	for _, tok := range []string{"", "garbage", "a.b", m.ReauthProof("req-a") + "x"} {
		if n, _, ok := m.ParseReauthProof(tok); ok {
			t.Fatalf("token %q parsed to %q, want refused", tok, n)
		}
	}
	// A proof signed by a different key is refused.
	other, _ := session.New([]byte("abcdef0123456789abcdef0123456789"), clk, true, newStore(t).Sessions())
	if n, _, ok := m.ParseReauthProof(other.ReauthProof("req-a")); ok {
		t.Fatalf("foreign-key proof parsed to %q, want refused", n)
	}
}

func TestReauthBindingBindsToExactSession(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	info, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no session")
	}
	nonce, _, _ := m.ParseReauthProof(m.ReauthProof("req-a"))
	const req = "req-a"
	binding := m.ReauthBinding(nonce, info, req)
	if !m.VerifyReauthBinding(binding, info, req) {
		t.Fatal("binding must verify for the exact session and request")
	}
	// A different session (same user, new login) must not satisfy it.
	otherInfo, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no second session")
	}
	if m.VerifyReauthBinding(binding, otherInfo, req) {
		t.Fatal("binding verified for a different session's record id")
	}
	// A different request id must not satisfy it (the binding is tied to the
	// exact authorization request that demanded the re-authentication).
	if m.VerifyReauthBinding(binding, info, "req-b") {
		t.Fatal("binding verified for a different request id")
	}
	// A forged, truncated or foreign-key binding never verifies.
	for _, tok := range []string{"", "garbage", "a.b", binding + "x"} {
		if m.VerifyReauthBinding(tok, info, req) {
			t.Fatalf("token %q verified, want refused", tok)
		}
	}
}

// A re-authentication binding must expire: once its demand is older than
// reauthTTL it must no longer fast-track the max_age=0 re-authentication,
// otherwise a captured continuation could be replayed hours later.
func TestReauthBindingExpires(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	info, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no session")
	}
	nonce, _, _ := m.ParseReauthProof(m.ReauthProof("req-a"))
	binding := m.ReauthBinding(nonce, info, "req-a")
	if !m.VerifyReauthBinding(binding, info, "req-a") {
		t.Fatal("binding must verify while fresh")
	}
	// Advance past reauthTTL: the same signed binding is now stale.
	clk.t = clk.t.Add(16 * time.Minute)
	if m.VerifyReauthBinding(binding, info, "req-a") {
		t.Fatal("stale binding verified, want refused")
	}
}

// A re-authentication binding minted for one request must not satisfy a
// different request, even with the same session: it is bound to the exact
// authorization request that demanded the re-authentication.
func TestReauthBindingRejectsDifferentRequest(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	info, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no session")
	}
	nonce, _, _ := m.ParseReauthProof(m.ReauthProof("req-a"))
	a := m.ReauthBinding(nonce, info, "req-a")
	if !m.VerifyReauthBinding(a, info, "req-a") {
		t.Fatal("binding must verify for its own request")
	}
	if m.VerifyReauthBinding(a, info, "req-b") {
		t.Fatal("binding for req-a verified against req-b")
	}
}

func TestReauthProofExpires(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	proof := m.ReauthProof("req-a")
	// Advance past reauthTTL: the same signed proof is now stale.
	clk.t = clk.t.Add(16 * time.Minute)
	if n, _, ok := m.ParseReauthProof(proof); ok {
		t.Fatalf("stale proof parsed to %q, want refused", n)
	}
}

// The demand is signed together with the request fingerprint, so a proof
// minted for one request cannot be re-used for another: ParseReauthProof
// returns the fingerprint that was signed at mint time, and a proof never
// yields a different request id than the one it was minted for.
func TestReauthProofCarriesTheRequestFingerprint(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	nonceA, idA, ok := m.ParseReauthProof(m.ReauthProof("req-a"))
	if !ok || idA != "req-a" {
		t.Fatalf("proof = nonce %q id %q ok %v, want id req-a", nonceA, idA, ok)
	}
	nonceB, idB, ok := m.ParseReauthProof(m.ReauthProof("req-b"))
	if !ok || idB != "req-b" {
		t.Fatalf("proof = nonce %q id %q ok %v, want id req-b", nonceB, idB, ok)
	}
	if nonceA == nonceB || idA == idB {
		t.Fatal("two distinct requests must yield distinct nonces and request ids")
	}
}

func TestReturnTokenRoundTripAndTamper(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	const rq = "client_id=client-a&max_age=0&scope=openid&_reauth=abc.def"

	got, ok := m.VerifyReturnToken(m.ReturnToken(rq))
	if !ok || got != rq {
		t.Fatalf("verified return = %q ok=%v, want %q", got, ok, rq)
	}
	for _, tok := range []string{"", "garbage", "a.b", m.ReturnToken(rq) + "x"} {
		if gt, ok := m.VerifyReturnToken(tok); ok {
			t.Fatalf("token %q verified to %q, want refused", tok, gt)
		}
	}
	// A token signed by a different key is refused.
	other, _ := session.New([]byte("abcdef0123456789abcdef0123456789"), clk, true, newStore(t).Sessions())
	if gt, ok := m.VerifyReturnToken(other.ReturnToken(rq)); ok {
		t.Fatalf("foreign-key return verified to %q, want refused", gt)
	}
}

func TestReturnTokenExpires(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	tok := m.ReturnToken("client_id=client-a")
	clk.t = clk.t.Add(16 * time.Minute)
	if gt, ok := m.VerifyReturnToken(tok); ok {
		t.Fatalf("stale return token verified to %q, want refused", gt)
	}
}

// The consent-completion proof is signed together with the request
// fingerprint and carries a fresh nonce; a forged, truncated or
// foreign-key token never yields a request id.
func TestConsentProofRoundTripAndTamper(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)

	nonce, reqID, ok := m.ParseConsentProof(m.ConsentProof("req-a"))
	if !ok || nonce == "" || reqID != "req-a" {
		t.Fatalf("proof did not parse to the nonce and request id: %q %q ok=%v", nonce, reqID, ok)
	}
	if a, _, _ := m.ParseConsentProof(m.ConsentProof("req-a")); a == nonce {
		t.Fatal("two demands produced the same nonce")
	}
	for _, tok := range []string{"", "garbage", "a.b", m.ConsentProof("req-a") + "x"} {
		if n, _, ok := m.ParseConsentProof(tok); ok {
			t.Fatalf("token %q parsed to %q, want refused", tok, n)
		}
	}
	other, _ := session.New([]byte("abcdef0123456789abcdef0123456789"), clk, true, newStore(t).Sessions())
	if n, _, ok := m.ParseConsentProof(other.ConsentProof("req-a")); ok {
		t.Fatalf("foreign-key proof parsed to %q, want refused", n)
	}
}

// A consent completion binding is tied to the exact session record and
// request it was minted for; any other session, request or a forged token
// must not verify.
func TestConsentBindingBindsToExactSession(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	info, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no session")
	}
	nonce, _, _ := m.ParseConsentProof(m.ConsentProof("req-a"))
	binding := m.ConsentBinding(nonce, info.RecordID, "req-a")
	if !m.VerifyConsentBinding(binding, info.RecordID, "req-a") {
		t.Fatal("binding must verify for the exact session and request")
	}
	otherInfo, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no second session")
	}
	if m.VerifyConsentBinding(binding, otherInfo.RecordID, "req-a") {
		t.Fatal("binding verified for a different session record id")
	}
	if m.VerifyConsentBinding(binding, info.RecordID, "req-b") {
		t.Fatal("binding verified for a different request id")
	}
	for _, tok := range []string{"", "garbage", "a.b", binding + "x"} {
		if m.VerifyConsentBinding(tok, info.RecordID, "req-a") {
			t.Fatalf("token %q verified, want refused", tok)
		}
	}
}

// A consent completion binding expires with its proof: after the TTL the
// same signed token no longer permits skipping the consent page.
func TestConsentBindingExpires(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	info, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no session")
	}
	nonce, _, _ := m.ParseConsentProof(m.ConsentProof("req-a"))
	binding := m.ConsentBinding(nonce, info.RecordID, "req-a")
	if !m.VerifyConsentBinding(binding, info.RecordID, "req-a") {
		t.Fatal("binding must verify while fresh")
	}
	// Exact 15-minute expiry boundary is refused (aligning with store <= pruning).
	clk.t = clk.t.Add(session.ReauthTTL())
	if m.VerifyConsentBinding(binding, info.RecordID, "req-a") {
		t.Fatal("boundary-expired binding verified, want refused")
	}
}

// Binding hashes are keyed by the stable demand nonce, not the timestamped
// completion token, so two bindings minted at different times for the same
// demand always collide on the exact same single-use key.
func TestBindingHashesKeyedByStableDemandNonce(t *testing.T) {
	clk := &fixedClock{t: time.Unix(1_700_000_000, 0)}
	m := newManager(t, clk, true)
	info, ok := m.Lookup(request(issue(t, m, "alice")))
	if !ok {
		t.Fatal("no session")
	}
	rNonce, _, ok := m.ParseReauthProof(m.ReauthProof("req-a"))
	if !ok {
		t.Fatal("reauth proof failed")
	}
	rb1 := m.ReauthBinding(rNonce, info, "req-a")
	cNonce, _, ok := m.ParseConsentProof(m.ConsentProof("req-a"))
	if !ok {
		t.Fatal("consent proof failed")
	}
	cb1 := m.ConsentBinding(cNonce, info.RecordID, "req-a")

	clk.t = clk.t.Add(5 * time.Second)
	rb2 := m.ReauthBinding(rNonce, info, "req-a")
	cb2 := m.ConsentBinding(cNonce, info.RecordID, "req-a")
	if rb1 == rb2 || cb1 == cb2 {
		t.Fatal("expected distinct timestamped tokens")
	}
	if m.ReauthBindingHash(rb1) != m.ReauthBindingHash(rb2) {
		t.Fatal("ReauthBindingHash differed across timestamps for the same demand nonce")
	}
	if m.ConsentBindingHash(cb1) != m.ConsentBindingHash(cb2) {
		t.Fatal("ConsentBindingHash differed across timestamps for the same demand nonce")
	}
	if m.ReauthBindingHash(rb1) == m.ReauthDemandHash(rNonce) || m.ConsentBindingHash(cb1) == m.ConsentDemandHash(cNonce) {
		t.Fatal("demand and binding hashes must be domain-separated")
	}
}
