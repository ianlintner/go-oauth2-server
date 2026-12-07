package token_test

import (
	"context"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/token"
)

func TestIssueIDTokenIncludesSessionSID(t *testing.T) {
	svc := newIDService(t)
	idt, err := svc.IssueIDToken(context.Background(), token.IDTokenParams{
		ClientID: "client-a", Subject: "user-1", SessionID: "public-sid-abc",
	})
	if err != nil {
		t.Fatalf("IssueIDToken: %v", err)
	}
	if got := rawClaims(t, idt)["sid"]; got != "public-sid-abc" {
		t.Fatalf("sid claim = %v", got)
	}
}

func TestIssueIDTokenOmitsEmptySessionSID(t *testing.T) {
	svc := newIDService(t)
	idt, err := svc.IssueIDToken(context.Background(), token.IDTokenParams{ClientID: "client-a", Subject: "user-1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rawClaims(t, idt)["sid"]; ok {
		t.Fatal("sid present without a session")
	}
}
