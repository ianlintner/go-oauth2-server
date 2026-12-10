package social

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// hmacKey derives a purpose-separated key from the session secret so social
// state can never be used as an OAuth session cookie or CSRF token.
func hmacKey(key []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte("oauth2-social-login-state-v1"))
	return m.Sum(nil)
}

// Sentinel errors for state handling. They are opaque to clients: the HTTP
// layer maps every one of them to the contract's access_denied.
var (
	ErrInvalidState  = errors.New("social: invalid login state")
	ErrStateConsumed = errors.New("social: state already consumed")
)

// State is the signed, self-contained login state. It never holds provider
// credentials; the PKCE verifier is server-generated and travels only inside
// the signed cookie.
type State struct {
	State    string `json:"s"`
	Provider string `json:"p"`
	Verifier string `json:"v"`
	ReturnTo string `json:"r,omitempty"`
	Expires  int64  `json:"e"`
	mac      []byte
	key      []byte
}

// Codec signs, verifies and single-use consumes social login states.
type Codec struct {
	key      []byte
	ttl      time.Duration
	now      func() time.Time
	mu       sync.Mutex
	consumed map[string]int64
	// Replay is the shared, database-backed replay store. When set it is the
	// authority for single-use state, so the guarantee survives restarts and
	// holds across replicas. Nil uses the in-process map (tests/in-memory).
	Replay oauth.JWTReplayRepository
}

// NewCodec returns a Codec keyed by a purpose-derived HMAC of key.
func NewCodec(key []byte, ttl time.Duration) *Codec {
	return &Codec{
		key:      hmacKey(key),
		ttl:      ttl,
		now:      time.Now,
		consumed: make(map[string]int64),
	}
}

// Issue generates a fresh 256-bit state (and a PKCE verifier) bound to the
// named provider.
func (c *Codec) Issue(provider, returnTo string) (State, error) {
	state, err := randomToken(32)
	if err != nil {
		return State{}, err
	}
	verifier, err := randomToken(32)
	if err != nil {
		return State{}, err
	}
	return State{
		State: state, Provider: provider, Verifier: verifier,
		ReturnTo: SafeReturnTo(returnTo), Expires: c.now().Add(c.ttl).Unix(),
		key: c.key,
	}, nil
}

func (s State) payload() ([]byte, error) {
	return json.Marshal(struct {
		S, P, V, R string
		E          int64
	}{s.State, s.Provider, s.Verifier, s.ReturnTo, s.Expires})
}

func sign(key, payload []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(payload)
	return m.Sum(nil)
}

// Seal returns the signed cookie value for this state.
func (s State) Seal() (string, error) {
	if len(s.key) == 0 {
		return "", ErrInvalidState
	}
	payloadJSON, err := s.payload()
	if err != nil {
		return "", err
	}
	// The JSON envelope is base64url-encoded so cookie characters stay safe.
	body := base64.RawURLEncoding.EncodeToString(payloadJSON)
	return body + "." + base64.RawURLEncoding.EncodeToString(sign(s.key, []byte(body))), nil
}

// Open verifies a sealed state cookie and its expiry.
func (c *Codec) Open(cookie string) (State, error) {
	parts := strings.Split(cookie, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return State{}, ErrInvalidState
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(mac, sign(c.key, []byte(parts[0]))) {
		return State{}, ErrInvalidState
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return State{}, ErrInvalidState
	}
	var wire struct {
		S string `json:"s"`
		P string `json:"p"`
		V string `json:"v"`
		R string `json:"r"`
		E int64  `json:"e"`
	}
	if err := json.Unmarshal(data, &wire); err != nil || wire.S == "" || wire.P == "" || wire.V == "" {
		return State{}, ErrInvalidState
	}
	if wire.E <= c.now().Unix() {
		return State{}, ErrInvalidState
	}
	return State{State: wire.S, Provider: wire.P, Verifier: wire.V, ReturnTo: wire.R, Expires: wire.E, key: c.key, mac: mac}, nil
}

// Consume marks a state as used. It is called on every callback that reaches
// the state check, including ones rejected later, so a copied cookie cannot
// be replayed. With a shared replay store configured, consumption is atomic
// across processes; otherwise the in-process map is used.
func (c *Codec) Consume(cookie string) error {
	return c.ConsumeContext(context.Background(), cookie)
}

// ConsumeContext is Consume with the request context for the shared store.
func (c *Codec) ConsumeContext(ctx context.Context, cookie string) error {
	st, err := c.Open(cookie)
	if err != nil {
		return err
	}
	fingerprint := base64.RawURLEncoding.EncodeToString(sign(c.key, []byte(st.State)))
	if c.Replay != nil {
		if err := c.Replay.InsertIfAbsent(ctx, "social-login-state", fingerprint, c.now(), time.Unix(st.Expires, 0)); err != nil {
			if errors.Is(err, oauth.ErrConflict) {
				return ErrStateConsumed
			}
			return err
		}
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().Unix()
	for k, exp := range c.consumed {
		if exp <= now {
			delete(c.consumed, k)
		}
	}
	if _, exists := c.consumed[fingerprint]; exists {
		return ErrStateConsumed
	}
	c.consumed[fingerprint] = st.Expires
	return nil
}

// SafeReturnTo accepts only same-origin absolute paths that cannot be
// reinterpreted as an authority by a browser or proxy. Rejecting percent-
// encoded separators closes the "/%2fhost" and "/%5chost" redirects.
func SafeReturnTo(raw string) string {
	if raw == "" || raw[0] != '/' || (len(raw) > 1 && (raw[1] == '/' || raw[1] == '\\')) ||
		strings.ContainsRune(raw, '\\') {
		return "/"
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "/%2f") || strings.HasPrefix(lower, "/%5c") ||
		strings.Contains(lower, "/%2f") || strings.Contains(lower, "/%5c") {
		return "/"
	}
	if u, err := url.Parse(raw); err != nil || u.Scheme != "" || u.Host != "" || u.Fragment != "" {
		return "/"
	}
	return raw
}

func decodeBounded(res *http.Response, v any) error {
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return err
	}
	if len(body) == 0 || !json.Valid(body) {
		return fmt.Errorf("invalid provider JSON")
	}
	return json.Unmarshal(bytes.TrimSpace(body), v)
}
