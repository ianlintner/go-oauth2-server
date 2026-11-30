package token_test

import (
	"context"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/jwt"
	"github.com/ianlintner/go-oauth2-server/internal/token"
)

const testX5t = "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"

func TestIssueX5tS256BindsCertificate(t *testing.T) {
	ks := newKeySet(t)
	svc, _ := newService(t, ks, newStore(t))
	at, err := svc.Issue(context.Background(), token.IssueParams{ClientID: "c", Subject: "u", Scope: "openid", Audience: []string{testIssuer}, X5tS256: testX5t})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if at.TokenType != "Bearer" {
		t.Fatalf("token type = %q, want Bearer (RFC 8705 keeps the token type)", at.TokenType)
	}
	cnf, _ := rawClaims(t, at.Value)["cnf"].(map[string]any)
	if len(cnf) != 1 || cnf["x5t#S256"] != testX5t {
		t.Fatalf("cnf = %v, want only x5t#S256", cnf)
	}
	v, err := svc.VerifyAccessToken(context.Background(), at.Value)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if v.X5tS256 != testX5t || v.JKT != "" {
		t.Fatalf("verified = %+v, want x5t only", v)
	}
	info, err := svc.Introspect(context.Background(), at.Value)
	if err != nil || !info.Active {
		t.Fatalf("introspect = %+v, %v", info, err)
	}
	if info.X5tS256 != testX5t || info.JKT != "" || info.TokenType != "Bearer" {
		t.Fatalf("introspect = %+v, want x5t binding and Bearer", info)
	}
}

func TestIssueRefusesBothConfirmationMethods(t *testing.T) {
	svc, _ := newService(t, newKeySet(t), newStore(t))
	_, err := svc.Issue(context.Background(), token.IssueParams{ClientID: "c", Subject: "u", Audience: []string{testIssuer}, JKT: "k", X5tS256: testX5t})
	if err == nil {
		t.Fatal("issued a token bound to both jkt and x5t#S256")
	}
}

// TestResolveCnfFailsClosed forges tokens with this server's key (and a real
// persisted jti) carrying every unsupported cnf shape: all must be invalid and
// inactive, never read as unbound.
func TestResolveCnfFailsClosed(t *testing.T) {
	ks := newKeySet(t)
	svc, _ := newService(t, ks, newStore(t))
	base := issue(t, svc, "c", "u", "read")
	claims := rawClaims(t, base.Value)
	signer := jwt.NewSigner(ks, jwt.WithType("at+jwt"))

	cases := map[string]any{
		"empty object":      map[string]any{},
		"null":              nil,
		"not an object":     "x5t#S256",
		"unknown member":    map[string]any{"jwk": map[string]any{}},
		"empty jkt":         map[string]any{"jkt": ""},
		"empty x5t":         map[string]any{"x5t#S256": ""},
		"non-string x5t":    map[string]any{"x5t#S256": 7},
		"array x5t":         map[string]any{"x5t#S256": []string{testX5t}},
		"non-string jkt":    map[string]any{"jkt": 1},
		"both":              map[string]any{"jkt": "k", "x5t#S256": testX5t},
		"x5t plus unknown":  map[string]any{"x5t#S256": testX5t, "other": "v"},
		"wrong thumbprint":  map[string]any{"x5t": testX5t},
		"x5t#S256 as jkt":   map[string]any{"x5t#S256": testX5t, "jkt": ""},
		"jkt plus x5t null": map[string]any{"jkt": "k", "x5t#S256": nil},
	}
	for name, cnf := range cases {
		forged := map[string]any{}
		for k, v := range claims {
			forged[k] = v
		}
		forged["cnf"] = cnf
		value, err := signer.Sign(context.Background(), forged)
		if err != nil {
			t.Fatalf("%s: sign: %v", name, err)
		}
		if _, err := svc.VerifyAccessToken(context.Background(), value); err == nil {
			t.Errorf("%s: VerifyAccessToken accepted cnf %v", name, cnf)
		}
		info, err := svc.Introspect(context.Background(), value)
		if err != nil || info.Active {
			t.Errorf("%s: Introspect = %+v, %v; want inactive", name, info, err)
		}
	}
}

func TestResolveAcceptsEachSingleMethod(t *testing.T) {
	ks := newKeySet(t)
	svc, _ := newService(t, ks, newStore(t))
	base := issue(t, svc, "c", "u", "read")
	claims := rawClaims(t, base.Value)
	signer := jwt.NewSigner(ks, jwt.WithType("at+jwt"))
	for name, cnf := range map[string]map[string]any{"jkt": {"jkt": "k"}, "x5t": {"x5t#S256": testX5t}} {
		forged := map[string]any{}
		for k, v := range claims {
			forged[k] = v
		}
		forged["cnf"] = cnf
		value, _ := signer.Sign(context.Background(), forged)
		if _, err := svc.VerifyAccessToken(context.Background(), value); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
