package storagetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// testJWTBearer exercises the persistent state the RFC 7523 grants need:
// client key metadata, trusted issuers, jti replay protection and local
// subject lookup for just-in-time provisioning.
func testJWTBearer(t *testing.T, f Factory) {
	t.Helper()
	ctx := context.Background()
	s := newStore(t, f)
	defer func() { _ = s.Close() }()

	// Client key metadata survives a round trip.
	c := oauth.Client{ID: "jwt-client", AuthMethod: oauth.MethodPrivateKeyJWT, JWKS: `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","kid":"pubkey","use":"sig","alg":"ES256"}]}`}
	if err := s.Clients().Create(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := s.Clients().Get(ctx, c.ID)
	if err != nil || got.JWKS != c.JWKS || got.JWKSURI != c.JWKSURI {
		t.Fatalf("client key metadata = %+v, %v", got, err)
	}

	// Trusted issuer registry.
	ti := oauth.TrustedIssuer{
		ID: "ti-1", Issuer: "https://issuer.example", JWKSURI: "https://issuer.example/jwks",
		AllowedAudiences: []string{"https://api.example"}, SubjectMapping: "sub",
		JITProvision: true, AllowedClientIDs: []string{"jwt-client"}, Enabled: true,
		CreatedAt: ref, UpdatedAt: ref,
	}
	if err := s.TrustedIssuers().Put(ctx, ti); err != nil {
		t.Fatal(err)
	}
	loaded, err := s.TrustedIssuers().Get(ctx, ti.Issuer)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID != ti.ID || loaded.JWKSURI != ti.JWKSURI || !loaded.JITProvision ||
		!loaded.Enabled || loaded.SubjectMapping != "sub" || len(loaded.AllowedAudiences) != 1 ||
		loaded.AllowedAudiences[0] != "https://api.example" || len(loaded.AllowedClientIDs) != 1 ||
		loaded.AllowedClientIDs[0] != "jwt-client" {
		t.Fatalf("trusted issuer round trip = %+v", loaded)
	}
	listed, err := s.TrustedIssuers().List(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("trusted issuer list = %+v, %v", listed, err)
	}
	if err := s.TrustedIssuers().Delete(ctx, ti.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TrustedIssuers().Get(ctx, ti.Issuer); !errors.Is(err, oauth.ErrNotFound) {
		t.Fatalf("deleted issuer error = %v", err)
	}

	// JTI replay: recording the same (scope, jti) twice conflicts; a second
	// scope (a different issuer or client) may use the same value.
	expires := ref.Add(5 * time.Minute)
	if err := s.JWTReplays().InsertIfAbsent(ctx, "jwt-bearer:https://issuer.example", "jti-1", ref, expires); err != nil {
		t.Fatal(err)
	}
	if err := s.JWTReplays().InsertIfAbsent(ctx, "jwt-bearer:https://issuer.example", "jti-1", ref, expires); !errors.Is(err, oauth.ErrConflict) {
		t.Fatalf("replay error = %v", err)
	}
	if err := s.JWTReplays().InsertIfAbsent(ctx, "client-1", "jti-1", ref, expires); err != nil {
		t.Fatal(err)
	}
	// Expired entries may be burned again after their validity window.
	if err := s.JWTReplays().InsertIfAbsent(ctx, "client-2", "jti-2", ref, ref.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.JWTReplays().InsertIfAbsent(ctx, "client-2", "jti-2", ref, expires); err != nil {
		t.Fatalf("expired replay blocked a fresh assertion: %v", err)
	}

	// Subject lookup for sub/email mapping and JIT provisioning.
	u := oauth.User{ID: "agent-1", Username: "agent-1", Email: "agent@example.com", Scopes: []string{"read"}}
	if err := s.Users().Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	if byID, err := s.Users().GetByID(ctx, u.ID); err != nil || byID.ID != u.ID {
		t.Fatalf("GetByID = %+v, %v", byID, err)
	}
	if byEmail, err := s.Users().GetByEmail(ctx, u.Email); err != nil || byEmail.ID != u.ID {
		t.Fatalf("GetByEmail = %+v, %v", byEmail, err)
	}
	if _, err := s.Users().GetByEmail(ctx, "unknown@example.com"); !errors.Is(err, oauth.ErrNotFound) {
		t.Fatalf("unknown email error = %v", err)
	}
}
