package authcode_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/ianlintner/go-oauth2-server/internal/authcode"
	"github.com/ianlintner/go-oauth2-server/internal/oauth"
	"github.com/ianlintner/go-oauth2-server/internal/secret"
)

// RFC 9101 JWT-secured authorization request (JAR) unit coverage.

const (
	jarIssuer  = "https://as.example"
	jarClient  = "client-jar"
	jarKeyID   = "jar-key"
	jarSecret  = "jar-client-secret"
	jarRAType  = "payment_initiation"
	jarObjType = "oauth-authz-req+jwt"
)

type jarEnv struct {
	*env
	key *rsa.PrivateKey
}

// newJAREnv is newEnv with an issuer (needed for aud checks) and a
// confidential private_key_jwt client whose JWKS holds key.
func newJAREnv(t *testing.T, mod func(*authcode.Config)) *jarEnv {
	t.Helper()
	e := newEnvWith(t, func(c *authcode.Config) {
		c.MaxConcurrentHashes = -1
		c.Issuer = jarIssuer
		c.TokenEndpoint = jarIssuer + "/oauth/token"
		c.AuthorizationDetailsTypes = []string{jarRAType}
		if mod != nil {
			mod(c)
		}
	})
	key := jarRSAKey(t)
	h, err := secret.Hash(oauth.CryptoRandom{}, jarSecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.Clients().Create(context.Background(), oauth.Client{
		ID: jarClient, SecretHash: h, AuthMethod: "private_key_jwt", RedirectURIs: []string{callback},
		Scopes: []string{"read", "write"}, GrantTypes: []string{"authorization_code", "refresh_token"},
		JWKS: jarJWKS(t, &key.PublicKey, jarKeyID),
	}); err != nil {
		t.Fatal(err)
	}
	return &jarEnv{env: e, key: key}
}

func jarRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jarJWKS(t *testing.T, pub *rsa.PublicKey, kid string) string {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig"}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// jarSign signs claims as a compact JWS with alg and key.
func jarSign(t *testing.T, alg jose.SignatureAlgorithm, key any, kid, typ string, claims map[string]any) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: kid, Algorithm: string(alg)}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// unsignedObject builds an RFC 7519 §6 unsecured JWT (alg=none).
func unsignedObject(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc(payload) + "."
}

// jarClaims is a valid request object for clientID, as a mutable map.
func (e *jarEnv) jarClaims(clientID string) map[string]any {
	now := e.clock.Now()
	return map[string]any{
		"iss": clientID, "aud": jarIssuer, "client_id": clientID,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nbf": now.Unix(),
		"response_type": "code", "redirect_uri": callback, "scope": "read",
		"state": "jar-state", "code_challenge": challenge, "code_challenge_method": "S256",
	}
}

func (e *jarEnv) signed(t *testing.T, claims map[string]any) string {
	t.Helper()
	return jarSign(t, jose.RS256, e.key, jarKeyID, jarObjType, claims)
}

// resolve runs the full front-channel path for a request object passed by
// value: RequestObjectParams, ResolveClient, ValidateAuthRequest.
func (e *jarEnv) resolve(t *testing.T, clientID, object string, outer ...string) (authcode.AuthRequest, error) {
	t.Helper()
	ctx := context.Background()
	p, err := e.svc.RequestObjectParams(ctx, params(t, append([]string{"client_id", clientID, "request", object}, outer...)...))
	if err != nil {
		return authcode.AuthRequest{}, err
	}
	c, uri, err := e.svc.ResolveClient(ctx, p)
	if err != nil {
		return authcode.AuthRequest{}, err
	}
	return e.svc.ValidateAuthRequest(c, uri, p, true)
}

func TestJARSignedRS256WithRegisteredJWKS(t *testing.T) {
	e := newJAREnv(t, nil)
	req, err := e.resolve(t, jarClient, e.signed(t, e.jarClaims(jarClient)))
	if err != nil {
		t.Fatalf("signed request object: %v", err)
	}
	if req.Client.ID != jarClient || req.RedirectURI != callback || req.Scope != "read" || req.State != "jar-state" || req.CodeChallenge != challenge {
		t.Fatalf("request = %+v", req)
	}
	// The request is redeemable end to end with private_key_jwt.
	code, err := e.svc.IssueCode(context.Background(), req, e.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := e.clock.Now()
	assertion := jarSign(t, jose.RS256, e.key, jarKeyID, "JWT", map[string]any{
		"iss": jarClient, "sub": jarClient, "aud": jarIssuer + "/oauth/token",
		"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "jti": "jar-assert-1",
	})
	tok, err := e.token("", codeParams(t, code, "client_id", jarClient,
		"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion", assertion))
	if err != nil || tok.AccessToken == "" || tok.Scope != "read" {
		t.Fatalf("token = %+v, err = %v", tok, err)
	}
}

func TestJARAcceptsAuthorizationEndpointAudienceAndJWTType(t *testing.T) {
	e := newJAREnv(t, nil)
	c := e.jarClaims(jarClient)
	c["aud"] = []string{"https://other.example", jarIssuer + "/oauth/authorize"}
	if _, err := e.resolve(t, jarClient, jarSign(t, jose.RS256, e.key, jarKeyID, "JWT", c)); err != nil {
		t.Fatalf("aud = authorization endpoint, typ = JWT: %v", err)
	}
}

// RFC 9101 §6.3: only the request object's parameters are used; query
// parameters outside it are ignored, even when they conflict.
func TestJARClaimsOverrideQueryParameters(t *testing.T) {
	e := newJAREnv(t, nil)
	obj := e.signed(t, e.jarClaims(jarClient))
	p, err := e.svc.RequestObjectParams(context.Background(), params(t,
		"client_id", jarClient, "request", obj,
		"scope", "write", "state", "outer-state", "redirect_uri", "https://evil.example/cb",
		"nonce", "outer-nonce", "response_type", "token"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Get("scope") != "read" || p.Get("state") != "jar-state" || p.Get("redirect_uri") != callback || p.Get("response_type") != "code" {
		t.Fatalf("object claims did not win: scope=%q state=%q redirect=%q rt=%q", p.Get("scope"), p.Get("state"), p.Get("redirect_uri"), p.Get("response_type"))
	}
	if p.Has("nonce") || p.Has("request") {
		t.Fatalf("query-only parameters leaked into the request: nonce=%q request=%v", p.Get("nonce"), p.Has("request"))
	}
	req, err := e.resolve(t, jarClient, obj, "scope", "write", "redirect_uri", "https://evil.example/cb")
	if err != nil || req.Scope != "read" || req.RedirectURI != callback {
		t.Fatalf("request = %+v, err = %v", req, err)
	}
}

func TestJARCarriesAuthorizationDetailsClaim(t *testing.T) {
	e := newJAREnv(t, nil)
	c := e.jarClaims(jarClient)
	c["authorization_details"] = []any{map[string]any{"type": jarRAType, "actions": []string{"initiate"}}}
	req, err := e.resolve(t, jarClient, e.signed(t, c))
	if err != nil {
		t.Fatal(err)
	}
	if req.AuthorizationDetails != `[{"actions":["initiate"],"type":"payment_initiation"}]` {
		t.Fatalf("authorization_details = %q", req.AuthorizationDetails)
	}
}

// The server stores only secret hashes, so an HS256 object keyed by the
// client secret cannot be verified and is refused (see jar.go), both for a
// client_secret_basic client and for one with a registered JWKS.
func TestJARRefusesHS256WithClientSecret(t *testing.T) {
	e := newJAREnv(t, nil)
	c := e.jarClaims("client-a")
	obj := jarSign(t, jose.HS256, []byte("test-only-secret-padded-to-32-bytes!"), "", jarObjType, c)
	_, err := e.resolve(t, "client-a", obj)
	wantCode(t, err, oauth.CodeInvalidRequestObject)

	c = e.jarClaims(jarClient)
	obj = jarSign(t, jose.HS256, []byte(jarSecret+"-padded-to-32-bytes-long"), jarKeyID, jarObjType, c)
	_, err = e.resolve(t, jarClient, obj)
	wantCode(t, err, oauth.CodeInvalidRequestObject)
}

func TestJARRejections(t *testing.T) {
	e := newJAREnv(t, nil)
	other := jarRSAKey(t)
	now := e.clock.Now()
	with := func(mod func(map[string]any)) string {
		c := e.jarClaims(jarClient)
		mod(c)
		return e.signed(t, c)
	}
	for _, tc := range []struct {
		name   string
		client string
		object string
		want   oauth.Code
	}{
		{"wrong client_id claim", jarClient, with(func(c map[string]any) { c["client_id"] = "client-a" }), oauth.CodeInvalidRequest},
		{"wrong iss", jarClient, with(func(c map[string]any) { c["iss"] = "client-a" }), oauth.CodeInvalidRequestObject},
		{"wrong aud", jarClient, with(func(c map[string]any) { c["aud"] = "https://other.example" }), oauth.CodeInvalidRequestObject},
		{"expired exp", jarClient, with(func(c map[string]any) { c["exp"] = now.Add(-time.Second).Unix() }), oauth.CodeInvalidRequestObject},
		{"exp equals now", jarClient, with(func(c map[string]any) { c["exp"] = now.Unix() }), oauth.CodeInvalidRequestObject},
		{"non-numeric exp", jarClient, with(func(c map[string]any) { c["exp"] = "soon" }), oauth.CodeInvalidRequestObject},
		{"nbf in the future", jarClient, with(func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() }), oauth.CodeInvalidRequestObject},
		{"iat in the future", jarClient, with(func(c map[string]any) { c["iat"] = now.Add(time.Hour).Unix() }), oauth.CodeInvalidRequestObject},
		{"missing iss", jarClient, with(func(c map[string]any) { delete(c, "iss") }), oauth.CodeInvalidRequestObject},
		{"missing aud", jarClient, with(func(c map[string]any) { delete(c, "aud") }), oauth.CodeInvalidRequestObject},
		{"missing exp", jarClient, with(func(c map[string]any) { delete(c, "exp") }), oauth.CodeInvalidRequestObject},
		{"nested request", jarClient, with(func(c map[string]any) { c["request"] = "x.y.z" }), oauth.CodeInvalidRequestObject},
		{"nested request_uri", jarClient, with(func(c map[string]any) { c["request_uri"] = "urn:x" }), oauth.CodeInvalidRequestObject},
		{"bad signature (other key, same kid)", jarClient, jarSign(t, jose.RS256, other, jarKeyID, jarObjType, e.jarClaims(jarClient)), oauth.CodeInvalidRequestObject},
		{"unsupported alg RS512", jarClient, jarSign(t, jose.RS512, e.key, jarKeyID, jarObjType, e.jarClaims(jarClient)), oauth.CodeInvalidRequestObject},
		{"unexpected typ", jarClient, jarSign(t, jose.RS256, e.key, jarKeyID, "at+jwt", e.jarClaims(jarClient)), oauth.CodeInvalidRequestObject},
		{"alg=none from a confidential client", jarClient, unsignedObject(t, e.jarClaims(jarClient)), oauth.CodeInvalidRequestObject},
		{"signed by a client without keys", "client-a", jarSign(t, jose.RS256, e.key, jarKeyID, jarObjType, e.jarClaims("client-a")), oauth.CodeInvalidRequestObject},
		{"malformed: not a JWS", jarClient, "not-a-jwt", oauth.CodeInvalidRequestObject},
		{"malformed: two parts", jarClient, "eyJhbGciOiJSUzI1NiJ9.e30", oauth.CodeInvalidRequestObject},
		{"malformed: header not base64url", jarClient, "%%%.e30.sig", oauth.CodeInvalidRequestObject},
		{"malformed: header not JSON", jarClient, base64.RawURLEncoding.EncodeToString([]byte("nope")) + ".e30.sig", oauth.CodeInvalidRequestObject},
		{"tampered payload", jarClient, tamper(t, e.signed(t, e.jarClaims(jarClient))), oauth.CodeInvalidRequestObject},
		{"unknown client", "nobody", e.signed(t, e.jarClaims("nobody")), oauth.CodeInvalidClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.svc.RequestObjectParams(context.Background(), params(t, "client_id", tc.client, "request", tc.object))
			wantCode(t, err, tc.want)
		})
	}
	// client_id is required outside the object.
	_, err := e.svc.RequestObjectParams(context.Background(), params(t, "request", e.signed(t, e.jarClaims(jarClient))))
	wantCode(t, err, oauth.CodeInvalidRequest)
}

// tamper swaps the payload of a signed JWS for a different one.
func tamper(t *testing.T, jws string) string {
	t.Helper()
	var head, sig string
	for i, n := 0, 0; i < len(jws); i++ {
		if jws[i] == '.' {
			if n == 0 {
				head = jws[:i]
			} else {
				sig = jws[i+1:]
			}
			n++
		}
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"client-jar","scope":"write"}`))
	return head + "." + payload + "." + sig
}

// Missing authorization parameters inside a verified object fail the
// ordinary validation, as they would on the query string.
func TestJARMissingAuthorizationParameters(t *testing.T) {
	e := newJAREnv(t, nil)
	for name, want := range map[string]oauth.Code{
		"response_type":  oauth.CodeInvalidRequest,
		"redirect_uri":   oauth.CodeInvalidRequest,
		"code_challenge": oauth.CodeInvalidRequest,
	} {
		t.Run(name, func(t *testing.T) {
			c := e.jarClaims(jarClient)
			delete(c, name)
			_, err := e.resolve(t, jarClient, e.signed(t, c))
			wantCode(t, err, want)
		})
	}
}

// RFC 9101 §10.5: alg=none is never accepted, from any client.
func TestJARUnsignedObjectFromPublicClient(t *testing.T) {
	e := newJAREnv(t, nil)
	for _, alg := range []string{"none", "NONE", "NoNe"} {
		for _, sig := range []string{"", "sig"} {
			head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + alg + `","typ":"JWT"}`))
			payload := base64.RawURLEncoding.EncodeToString([]byte(`{"client_id":"client-public","state":"u1"}`))
			_, err := e.svc.RequestObjectParams(context.Background(), params(t, "client_id", "client-public", "request", head+"."+payload+"."+sig))
			oe := wantCode(t, err, oauth.CodeInvalidRequestObject)
			if oe == nil || oe.Description != "unsigned (alg=none) request objects are not allowed" {
				t.Fatalf("alg %q sig %q: %v", alg, sig, oe)
			}
		}
	}
	plain := params(t, "response_type", "code", "client_id", "client-public", "redirect_uri", callback, "code_challenge", challenge, "code_challenge_method", "S256")
	c, uri, err := e.svc.ResolveClient(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ValidateRequest(c, uri, plain); err != nil {
		t.Fatalf("plain public request must still work: %v", err)
	}
}

// alg=none is rejected before any key lookup, even for a keyless client.
func TestJARUnsignedObjectRejectedBeforeKeyLookup(t *testing.T) {
	e := newJAREnv(t, nil)
	ctx := context.Background()
	const id = "client-public-nojwks"
	client := oauth.Client{ID: id, Public: true, AuthMethod: "none", RedirectURIs: []string{callback},
		Scopes: []string{"read"}, GrantTypes: []string{"authorization_code"}}
	if err := e.store.Clients().Create(ctx, client); err != nil {
		t.Fatal(err)
	}
	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + id + `","aud":"https://as.example"}`))
	_, err := e.svc.RequestObjectParams(ctx, params(t, "client_id", id, "request", head+"."+payload+"."))
	oe := wantCode(t, err, oauth.CodeInvalidRequestObject)
	if oe == nil || oe.Description != "unsigned (alg=none) request objects are not allowed" {
		t.Fatalf("description = %v, want the alg=none rejection (not a missing-key error)", oe)
	}
}

// RFC 9101 §10.5: when signed objects are required (server-wide or per
// client), alg=none and plain query requests are refused.
func TestJARRequireSignedRequestObject(t *testing.T) {
	e := newJAREnv(t, func(c *authcode.Config) { c.RequireSignedRequestObject = true })
	if !e.svc.RequireSignedRequestObject() {
		t.Fatal("RequireSignedRequestObject() = false")
	}
	_, err := e.svc.RequestObjectParams(context.Background(), params(t, "client_id", "client-public", "request", unsignedObject(t, e.jarClaims("client-public"))))
	wantCode(t, err, oauth.CodeInvalidRequestObject)

	plain := params(t, "response_type", "code", "client_id", "client-public", "redirect_uri", callback,
		"code_challenge", challenge, "code_challenge_method", "S256")
	c, uri, err := e.svc.ResolveClient(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.ValidateRequest(c, uri, plain)
	wantCode(t, err, oauth.CodeInvalidRequest)

	if _, err := e.resolve(t, jarClient, e.signed(t, e.jarClaims(jarClient))); err != nil {
		t.Fatalf("signed object under the policy: %v", err)
	}

	// Per-client metadata, server policy off.
	e2 := newJAREnv(t, nil)
	if err := e2.store.Clients().Create(context.Background(), oauth.Client{
		ID: "client-public-signed", Public: true, AuthMethod: "none", RedirectURIs: []string{callback},
		GrantTypes: []string{"authorization_code"}, RequireSignedRequestObject: true,
	}); err != nil {
		t.Fatal(err)
	}
	_, err = e2.svc.RequestObjectParams(context.Background(), params(t, "client_id", "client-public-signed", "request", unsignedObject(t, e2.jarClaims("client-public-signed"))))
	wantCode(t, err, oauth.CodeInvalidRequestObject)
	plain = params(t, "response_type", "code", "client_id", "client-public-signed", "redirect_uri", callback,
		"code_challenge", challenge, "code_challenge_method", "S256")
	c, uri, err = e2.svc.ResolveClient(context.Background(), plain)
	if err != nil {
		t.Fatal(err)
	}
	_, err = e2.svc.ValidateRequest(c, uri, plain)
	wantCode(t, err, oauth.CodeInvalidRequest)
}

// RFC 9126 §3: a request object may be pushed; its claims replace the form's
// authorization parameters.
func TestJARPushedRequestObject(t *testing.T) {
	e := newJAREnv(t, nil)
	now := e.clock.Now()
	assertion := func(jti string) string {
		return jarSign(t, jose.RS256, e.key, jarKeyID, "JWT", map[string]any{
			"iss": jarClient, "sub": jarClient, "aud": jarIssuer + "/oauth/token",
			"exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "jti": jti,
		})
	}
	push := func(object, jti string, extra ...string) (authcode.PushedResponse, error) {
		return e.svc.PushAuthorizationRequest(context.Background(), "", params(t, append([]string{
			"client_id", jarClient, "request", object,
			"client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
			"client_assertion", assertion(jti),
		}, extra...)...))
	}
	resp, err := push(e.signed(t, e.jarClaims(jarClient)), "par-1", "scope", "write", "state", "form-state")
	if err != nil {
		t.Fatalf("push: %v", err)
	}
	req, err := e.svc.RedeemPushed(context.Background(), jarClient, resp.RequestURI)
	if err != nil || req.Scope != "read" || req.State != "jar-state" {
		t.Fatalf("redeemed = %+v, err = %v", req, err)
	}

	c := e.jarClaims(jarClient)
	c["aud"] = "https://other.example"
	_, err = push(e.signed(t, c), "par-2")
	wantCode(t, err, oauth.CodeInvalidRequestObject)
}

// A non-string max_age claim is a hard error (max_age is parsed strictly), but
// an unknown parameter with a non-string value is ignored per RFC 6749 §3.1.
func TestJARBooleanMaxAgeRejectedUnknownParamsIgnored(t *testing.T) {
	e := newJAREnv(t, nil)
	// Boolean max_age must be refused.
	c := e.jarClaims(jarClient)
	c["max_age"] = true
	_, err := e.resolve(t, jarClient, e.signed(t, c))
	wantCode(t, err, oauth.CodeInvalidRequestObject)

	// An unknown extension with a boolean value is ignored, not an error: the
	// rest of the request still validates.
	c = e.jarClaims(jarClient)
	c["custom_extension"] = true
	if _, err := e.resolve(t, jarClient, e.signed(t, c)); err != nil {
		t.Fatalf("signed object with an unknown boolean extension: %v", err)
	}

	// A null max_age is also refused (not silently dropped).
	c = e.jarClaims(jarClient)
	c["max_age"] = nil
	_, err = e.resolve(t, jarClient, e.signed(t, c))
	wantCode(t, err, oauth.CodeInvalidRequestObject)
}
