package token_test

import (
	"context"
	"testing"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/token"
)

func TestIssueIDTokenIncludesAuthTime(t *testing.T) {
	svc := newIDService(t)
	login := time.Date(2026, 10, 18, 11, 59, 30, 0, time.UTC)
	idt, err := svc.IssueIDToken(context.Background(), token.IDTokenParams{
		ClientID: "client-a", Subject: "user-1", AuthTime: login,
	})
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	c := rawClaims(t, idt)
	authTime, _ := c["auth_time"].(float64)
	if int64(authTime) != login.Unix() {
		t.Fatalf("auth_time claim = %v, want %d", c["auth_time"], login.Unix())
	}
	iat, _ := c["iat"].(float64)
	if iat == 0 || authTime > iat {
		t.Fatalf("auth_time=%v must be <= iat=%v", authTime, iat)
	}
}

func TestIssueIDTokenOmitsZeroAuthTime(t *testing.T) {
	svc := newIDService(t)
	idt, err := svc.IssueIDToken(context.Background(), token.IDTokenParams{ClientID: "client-a", Subject: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rawClaims(t, idt)["auth_time"]; ok {
		t.Fatal("auth_time present without a nonzero auth time")
	}
}
