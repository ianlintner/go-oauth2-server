package authcode_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

// RFC 9396 rich authorization request (authorization_details) unit coverage.

const (
	rarType = "payment_initiation"
	// Canonical (sorted-key) encodings, as the server stores them.
	rarPay  = `{"actions":["initiate"],"locations":["https://bank.example/pay"],"type":"payment_initiation"}`
	rarRead = `{"actions":["read"],"type":"openid"}`
	rarBoth = `[` + rarPay + `,` + rarRead + `]`
)

type rarEnv struct {
	*env
	tokens *token.Service
}

// newRAREnv wires a real token service so access-token claims and
// introspection can be asserted.
func newRAREnv(t *testing.T) *rarEnv {
	t.Helper()
	var tokens *token.Service
	e := newEnvWith(t, func(c *authcode.Config) {
		c.MaxConcurrentHashes = -1
		c.Issuer = jarIssuer
		c.TokenEndpoint = jarIssuer + "/oauth/token"
		c.AuthorizationDetailsTypes = []string{rarType}
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		ks, err := jwt.NewKeySet(key)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err = token.New(token.Config{
			Issuer:   jarIssuer,
			Signer:   jwt.NewSigner(ks, jwt.WithType(token.AccessTokenType)),
			Verifier: jwt.NewVerifier(ks, jwt.WithRequiredType(token.AccessTokenType)),
			Keys:     ks, Store: c.Store, Clock: c.Clock, Random: c.Random,
		})
		if err != nil {
			t.Fatal(err)
		}
		c.Tokens = tokens
	})
	return &rarEnv{env: e, tokens: tokens}
}

// authorize validates a front-channel request for client-a carrying details.
func (e *rarEnv) authorize(t *testing.T, details string) (authcode.AuthRequest, error) {
	t.Helper()
	p := params(t, "response_type", "code", "client_id", "client-a", "redirect_uri", callback,
		"code_challenge", challenge, "code_challenge_method", "S256", "authorization_details", details)
	c, uri, err := e.svc.ResolveClient(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	return e.svc.ValidateRequest(c, uri, p)
}

func (e *rarEnv) codeFor(t *testing.T, details string) string {
	t.Helper()
	req, err := e.authorize(t, details)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	c, err := e.svc.IssueCode(context.Background(), req, e.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// introspectDetails returns the authorization_details of an access token, as
// both the introspection response and the raw JWT claim carry them.
func (e *rarEnv) introspectDetails(t *testing.T, at string) string {
	t.Helper()
	info, err := e.tokens.Introspect(context.Background(), at)
	if err != nil || !info.Active {
		t.Fatalf("introspect = %+v, err = %v", info, err)
	}
	b, err := json.Marshal(info.AuthorizationDetails)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func jwtClaims(t *testing.T, at string) map[string]any {
	t.Helper()
	parts := strings.Split(at, ".")
	if len(parts) != 3 {
		t.Fatalf("access token is not a JWS: %q", at)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func sameJSON(t *testing.T, got any, want string) bool {
	t.Helper()
	var w any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	var g any
	switch v := got.(type) {
	case string:
		if err := json.Unmarshal([]byte(v), &g); err != nil {
			return false
		}
	case json.RawMessage:
		if err := json.Unmarshal(v, &g); err != nil {
			return false
		}
	default:
		g = v
	}
	return reflect.DeepEqual(g, w)
}

func TestRARCarriedThroughCodeRefreshAndTokenClaims(t *testing.T) {
	e := newRAREnv(t)
	auth := basic("client-a", "test-only-secret")
	// Non-canonical input (whitespace, key order) is canonicalized.
	in := `[ {"type":"payment_initiation","locations":["https://bank.example/pay"],"actions":["initiate"]},
	         {"type":"openid","actions":["read"]} ]`
	req, err := e.authorize(t, in)
	if err != nil {
		t.Fatal(err)
	}
	if req.AuthorizationDetails != rarBoth {
		t.Fatalf("AuthRequest.AuthorizationDetails = %s, want %s", req.AuthorizationDetails, rarBoth)
	}
	c, err := e.svc.IssueCode(context.Background(), req, e.user.ID)
	if err != nil {
		t.Fatal(err)
	}

	tok, err := e.token(auth, codeParams(t, c))
	if err != nil {
		t.Fatal(err)
	}
	if string(tok.AuthorizationDetails) != rarBoth {
		t.Fatalf("TokenResponse.authorization_details = %s", tok.AuthorizationDetails)
	}
	if raw, _ := json.Marshal(tok); !strings.Contains(string(raw), `"authorization_details":[`) {
		t.Fatalf("token response JSON lacks the array: %s", raw)
	}
	if !sameJSON(t, jwtClaims(t, tok.AccessToken)["authorization_details"], rarBoth) {
		t.Fatalf("access token claim = %v", jwtClaims(t, tok.AccessToken)["authorization_details"])
	}
	if got := e.introspectDetails(t, tok.AccessToken); !sameJSON(t, got, rarBoth) {
		t.Fatalf("introspected details = %s", got)
	}

	// Refresh without the parameter inherits the full grant.
	r1, err := e.token(auth, params(t, "grant_type", "refresh_token", "refresh_token", tok.RefreshToken))
	if err != nil || string(r1.AuthorizationDetails) != rarBoth {
		t.Fatalf("refresh = %+v, err = %v", r1, err)
	}
	if !sameJSON(t, e.introspectDetails(t, r1.AccessToken), rarBoth) {
		t.Fatal("refreshed access token lost authorization_details")
	}
	// Narrowing to one granted element is allowed for this access token ...
	r2, err := e.token(auth, params(t, "grant_type", "refresh_token", "refresh_token", r1.RefreshToken, "authorization_details", "["+rarRead+"]"))
	if err != nil || string(r2.AuthorizationDetails) != "["+rarRead+"]" {
		t.Fatalf("narrowed refresh = %+v, err = %v", r2, err)
	}
	if !sameJSON(t, jwtClaims(t, r2.AccessToken)["authorization_details"], "["+rarRead+"]") {
		t.Fatal("narrowed access token claim mismatch")
	}
}

func TestRARCodeRedemptionMayNarrow(t *testing.T) {
	e := newRAREnv(t)
	c := e.codeFor(t, rarBoth)
	tok, err := e.token(basic("client-a", "test-only-secret"), codeParams(t, c, "authorization_details", "["+rarPay+"]"))
	if err != nil || string(tok.AuthorizationDetails) != "["+rarPay+"]" {
		t.Fatalf("narrowed code redemption = %+v, err = %v", tok, err)
	}
}

func TestRARRejectsWideningOnCodeRedemption(t *testing.T) {
	e := newRAREnv(t)
	auth := basic("client-a", "test-only-secret")
	wider := `[{"type":"payment_initiation","actions":["initiate","cancel"],"locations":["https://bank.example/pay"]}]`
	_, err := e.token(auth, codeParams(t, e.codeFor(t, "["+rarPay+"]"), "authorization_details", wider))
	wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)

	_, err = e.token(auth, codeParams(t, e.codeFor(t, "["+rarPay+"]"), "authorization_details", rarBoth))
	wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)

	// None granted: any request is a widening.
	_, err = e.token(auth, codeParams(t, e.codeFor(t, ""), "authorization_details", "["+rarRead+"]"))
	wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)

	// Malformed on redemption is also invalid_authorization_details.
	_, err = e.token(auth, codeParams(t, e.codeFor(t, rarBoth), "authorization_details", "{"))
	wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)
}

func TestRARRejectsWideningOnRefresh(t *testing.T) {
	e := newRAREnv(t)
	auth := basic("client-a", "test-only-secret")
	tok, err := e.token(auth, codeParams(t, e.codeFor(t, "["+rarPay+"]")))
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.token(auth, params(t, "grant_type", "refresh_token", "refresh_token", tok.RefreshToken, "authorization_details", rarBoth))
	wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)

	// The refused attempt did not rotate the token, and a narrowed refresh
	// does not widen the family: the next omitted refresh gets the original
	// grant, never more.
	r, err := e.token(auth, params(t, "grant_type", "refresh_token", "refresh_token", tok.RefreshToken))
	if err != nil || string(r.AuthorizationDetails) != "["+rarPay+"]" {
		t.Fatalf("refresh after refused widening = %+v, err = %v", r, err)
	}

	// A family granted without details cannot gain any.
	plain, err := e.token(auth, codeParams(t, e.codeFor(t, "")))
	if err != nil || plain.AuthorizationDetails != nil {
		t.Fatalf("plain token = %+v, err = %v", plain, err)
	}
	if _, present := jwtClaims(t, plain.AccessToken)["authorization_details"]; present {
		t.Fatal("access token without a grant carries authorization_details")
	}
	_, err = e.token(auth, params(t, "grant_type", "refresh_token", "refresh_token", plain.RefreshToken, "authorization_details", "["+rarRead+"]"))
	wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)
}

func TestRARValidationRejections(t *testing.T) {
	e := newRAREnv(t)
	many := "[" + strings.TrimSuffix(strings.Repeat(`{"type":"openid"},`, 33), ",") + "]"
	for name, details := range map[string]string{
		"malformed JSON":         `[{"type":"openid"`,
		"not an array":           `{"type":"openid"}`,
		"string":                 `"openid"`,
		"empty array":            `[]`,
		"trailing data":          `[{"type":"openid"}] []`,
		"element not an object":  `["openid"]`,
		"missing type":           `[{"actions":["read"]}]`,
		"empty type":             `[{"type":""}]`,
		"non-string type":        `[{"type":7}]`,
		"unknown type":           `[{"type":"account_information"}]`,
		"one unknown among good": `[{"type":"openid"},{"type":"nope"}]`,
		"actions not an array":   `[{"type":"openid","actions":"read"}]`,
		"locations not strings":  `[{"type":"openid","locations":[1,2]}]`,
		"datatypes not strings":  `[{"type":"openid","datatypes":[{}]}]`,
		"privileges not array":   `[{"type":"openid","privileges":true}]`,
		"identifier not string":  `[{"type":"openid","identifier":42}]`,
		"too many elements":      many,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := e.authorize(t, details)
			wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)
		})
	}
}

func TestRARAcceptsTypeSpecificFieldsAndAdvertisesTypes(t *testing.T) {
	e := newRAREnv(t)
	req, err := e.authorize(t, `[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"123.50"},"identifier":"pay-1"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, req.AuthorizationDetails, `[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"123.50"},"identifier":"pay-1"}]`) {
		t.Fatalf("details = %s", req.AuthorizationDetails)
	}
	if got := e.svc.AuthorizationDetailsTypes(); !reflect.DeepEqual(got, []string{"openid", rarType}) {
		t.Fatalf("AuthorizationDetailsTypes = %v", got)
	}
}

func TestRARClientCredentialsAndUnsupportedGrants(t *testing.T) {
	e := newRAREnv(t)
	tok, err := e.token(basic("client-cc", "test-only-cc-secret"), params(t, "grant_type", "client_credentials", "authorization_details", "["+rarRead+"]"))
	if err != nil || string(tok.AuthorizationDetails) != "["+rarRead+"]" {
		t.Fatalf("client_credentials = %+v, err = %v", tok, err)
	}
	_, err = e.token(basic("client-cc", "test-only-cc-secret"), params(t, "grant_type", "client_credentials", "authorization_details", `[{"type":"nope"}]`))
	wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)

	_, err = e.token(basic("client-cc", "test-only-cc-secret"), params(t, "grant_type", "urn:ietf:params:oauth:grant-type:device_code", "device_code", "x", "authorization_details", "["+rarRead+"]"))
	wantCode(t, err, oauth.CodeInvalidAuthorizationDetails)
}

// An approval of the scope alone never covers authorization_details, and
// different details need a different approval.
func TestRARApprovalScopeBindsTheDetails(t *testing.T) {
	plain := authcode.ApprovalScope(authcode.AuthRequest{Scope: "read"})
	a := authcode.ApprovalScope(authcode.AuthRequest{Scope: "read", AuthorizationDetails: "[" + rarPay + "]"})
	b := authcode.ApprovalScope(authcode.AuthRequest{Scope: "read", AuthorizationDetails: rarBoth})
	if plain != "read" || a == plain || a == b || !strings.HasPrefix(a, "read authorization_details#") {
		t.Fatalf("ApprovalScope: plain=%q a=%q b=%q", plain, a, b)
	}
	e := newRAREnv(t)
	ctx := context.Background()
	if err := e.svc.RecordApproval(ctx, e.user.ID, "client-a", plain); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.svc.Approved(ctx, e.user.ID, "client-a", a); err != nil || ok {
		t.Fatalf("scope-only approval covers details: ok=%v err=%v", ok, err)
	}
	if err := e.svc.RecordApproval(ctx, e.user.ID, "client-a", a); err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.svc.Approved(ctx, e.user.ID, "client-a", a); !ok {
		t.Fatal("approval of the exact details does not cover them")
	}
	if ok, _ := e.svc.Approved(ctx, e.user.ID, "client-a", b); ok {
		t.Fatal("approval of some details covers different details")
	}
}
