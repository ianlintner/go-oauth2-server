// Package docsconsistency guards the documentation claims that were reverted
// by the bad conflict resolution in PR #55 (ee188b6). CI runs no documentation
// checks, so a stale docs edit can silently contradict the code again; these
// tests tie the four affected files to the source facts they describe.
package docsconsistency_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func repoFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func requireContains(t *testing.T, name, text string, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if !strings.Contains(text, fragment) {
			t.Errorf("%s must mention %q", name, fragment)
		}
	}
}

func requireNotContains(t *testing.T, name, text string, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if strings.Contains(text, fragment) {
			t.Errorf("%s must not contain %q", name, fragment)
		}
	}
}

// TestImplementedFeaturesDocumentedAsImplemented catches the regression where
// extended-grants.md said JAR/RAR/client assertions were not implemented and
// README dropped its JAR/RAR sentence, even though the implementations are
// present in internal/authcode.
func TestImplementedFeaturesDocumentedAsImplemented(t *testing.T) {
	for _, source := range []string{
		"internal/authcode/jar.go",
		"internal/authcode/rar.go",
		"internal/authcode/jwtbearer.go",
		"internal/authcode/client_secret_jwt.go",
	} {
		info, err := os.Stat(filepath.Join("..", "..", source))
		if err != nil {
			t.Fatalf("implementation %s is missing: %v", source, err)
		}
		if info.IsDir() {
			t.Fatalf("%s is a directory, not a source file", source)
		}
	}

	extended := repoFile(t, "docs/extended-grants.md")
	requireContains(t, "docs/extended-grants.md", extended,
		"JAR (RFC 9101) and RAR (RFC 9396) are implemented",
		"Client assertions (RFC 7523", "are implemented as well",
		"Token exchange (RFC 8693) **is**")
	requireNotContains(t, "docs/extended-grants.md", extended,
		"JAR, RAR, client assertions (RFC 9101/9396/7523) are\n  not implemented")

	readme := repoFile(t, "README.md")
	requireContains(t, "README.md", readme,
		"JAR (RFC 9101 request objects) and RAR (RFC 9396 `authorization_details`) are implemented",
		"`jar.go`/`rar.go`")
}

// TestReadmeListsMountedRoutes catches README losing the handler entries that
// server.go actually mounts.
func TestReadmeListsMountedRoutes(t *testing.T) {
	server := repoFile(t, "internal/server/server.go")
	readme := repoFile(t, "README.md")
	// Only the routes called out by the review are checked: they are mounted
	// unconditionally or behind documented opt-in flags.
	for _, route := range []string{
		"/oauth/authorize", "/oauth/token", "/oauth/userinfo",
		"/oauth/introspect", "/oauth/revoke", "/oauth/par",
		"/oauth/logout", "/connect/register", "/connect/register/{id}",
		"/healthz", "/health", "/ready", "/metrics",
		"/events/health", "/auth/login/{provider}", "/auth/callback/{provider}",
		"POST /conformance/rotate-signing-key",
	} {
		base := strings.SplitN(route, "{", 2)[0]
		if !strings.Contains(server, base) {
			t.Fatalf("server.go no longer mounts %s; update this test", route)
		}
		requireContains(t, "README.md", readme, route)
	}
	requireContains(t, "README.md", readme, "/conformance/storage-fault")
}

// TestHardeningClaimIsConsistentAcrossDocs ties the claimed hardening profile
// to the measured live run and the honest contract MUST-stable denominator.
func TestHardeningClaimIsConsistentAcrossDocs(t *testing.T) {
	manifest := repoFile(t, "conformance.yaml")
	requireContains(t, "conformance.yaml", manifest,
		"profiles: [core, token-lifecycle, oidc-basic, extended-grants, sender-constrained, operations, hardening, resource]",
		"d033aeb5e9c000a143511317d9306d419a8252a3", "deviations: []",
		"42 executed", "22 `stable`", "38 files", "4 cross-directory",
		"36/42", "22/22", "18/18", "6 deferred", "10/18", "V-10", "C-V1-PROMOTE-C",
		"prefer-ec-eddsa", "pq-default-server-created", "cross-jwt-confusion",
		"level: SHOULD", "draft/SHOULD passes are evidence, not MUST-stable",
	)
	requireNotContains(t, "conformance.yaml", manifest, "39/42", "claims 100%",
		"18/18 pass includes all four", "including all 18/18 MUST/MUST NOT Go")

	doc := repoFile(t, "docs/hardening.md")
	requireContains(t, "docs/hardening.md", doc,
		"Pinned contract: `d033aeb`", "claimed", "42 executed", "22 stable",
		"36/42", "22/22", "18/18", "6 deferred", "10/18", "V-10", "C-V1-PROMOTE-C",
		"prefer-ec-eddsa", "pq-default-server-created", "cross-jwt-confusion",
		"CONFORMANCE_PROFILE=hardening", "jq -e",
		"level: SHOULD", "evidence only, not MUST-stable coverage",
		"8 remaining\nMUST/MUST NOT",
	)
	requireNotContains(t, "docs/hardening.md", doc, "39/42", "3 intentionally deferred",
		"cover **18/18 MUST/MUST NOT**", "18/18 pass includes all four")

	readme := repoFile(t, "README.md")
	requireContains(t, "README.md", readme,
		"operations and hardening, and resource", "docs/hardening.md", "22 stable", "10/18", "V-10",
		"all `level: SHOULD`", "other 8 MUST/MUST NOT requirements",
	)
	requireNotContains(t, "README.md", readme, "39/42", "all 18/18 MUST/MUST NOT Go")
}

// TestConformancePinClaimsMatchSources verifies that neither conformance.yaml
// nor docs/sender-constrained.md misreports which contract pin CI uses.
func TestConformancePinClaimsMatchSources(t *testing.T) {
	contract := repoFile(t, "conformance-contract.yaml")
	commitRe := regexp.MustCompile(`(?m)^commit:\s*([0-9a-f]{40})\s*$`)
	match := commitRe.FindStringSubmatch(contract)
	if match == nil {
		t.Fatal("conformance-contract.yaml must pin a full 40-hex commit")
	}
	if !strings.HasPrefix(match[1], "d033aeb") {
		t.Fatalf("unexpected CI contract pin %s; update the docs and this test", match[1])
	}

	manifest := repoFile(t, "conformance.yaml")
	requireContains(t, "conformance.yaml", manifest,
		"d033aeb5e9c000a143511317d9306d419a8252a3", "Both this manifest and conformance-contract.yaml")
	requireNotContains(t, "conformance.yaml", manifest,
		"also pinned in conformance-contract.yaml",
		"b7620924068f32c8800cb23c8d47b6c1b2b6c583",
	)

	hardening := repoFile(t, "docs/hardening.md")
	requireContains(t, "docs/hardening.md", hardening,
		"Pinned contract: `"+match[1][:7]+"`", "CONFORMANCE_PROFILE=hardening",
		"POST /conformance/rotate-signing-key", "key-rotation")

	sender := repoFile(t, "docs/sender-constrained.md")
	requireContains(t, "docs/sender-constrained.md", sender,
		"Pinned contract: `d033aeb`", "12 are `stable`",
		"8 DPoP scenarios", "4 mTLS scenarios", "dpop.signature-verified",
		"mtls.tls-client-auth-dn")
	requireNotContains(t, "docs/sender-constrained.md", sender,
		"Pinned contract: `b762092`", "mTLS transport missing",
		"7\nDPoP scenarios")

	oidc := repoFile(t, "docs/oidc-session.md")
	requireContains(t, "docs/oidc-session.md", oidc,
		"Pinned contract: `d033aeb`",
		"`oidc-basic.prompt.max-age-and-auth-time`",
	)
}

// TestResourceClaimIsConsistentAcrossDocs ties the B3 two-stage resource claim
// to the measured live run, the honest MUST-stable denominator, and code facts.
func TestResourceClaimIsConsistentAcrossDocs(t *testing.T) {
	manifest := repoFile(t, "conformance.yaml")
	requireContains(t, "conformance.yaml", manifest,
		"profiles: [core, token-lifecycle, oidc-basic, extended-grants, sender-constrained, operations, hardening, resource]",
		"d033aeb5e9c000a143511317d9306d419a8252a3", "deviations: []",
		"35 executed", "34/35", "0 fail", "1 deferred", "18/18", "10/15", "66.7%",
		"client-credentials-invalid-target-unregistered", "V-10", "C-V1-PROMOTE-C",
		"fail-closed", "OAUTH2_CONFORMANCE_MODE=1", "docs/resource.md",
		"empty allow-list", "allowed_clients list is enforced", "no such ACL check",
	)
	requireNotContains(t, "conformance.yaml", manifest,
		"claims 100%", "35/35", "non-empty c.Resources")

	doc := repoFile(t, "docs/resource.md")
	requireContains(t, "docs/resource.md", doc,
		"Pinned contract: `d033aeb`", "claimed", "35 executed", "34/35", "18/18",
		"1 deferred", "10/15", "66.7%", "V-10", "C-V1-PROMOTE-C",
		"CONFORMANCE_PROFILE=resource", "jq -e", "fail-closed",
		"OAUTH2_CONFORMANCE_MODE=1", "protected-resource-registry",
		"empty", "enforced in both modes", "no such ACL check",
	)
	requireNotContains(t, "docs/resource.md", doc,
		"must still be non-empty", "every resource must satisfy")

	readme := repoFile(t, "README.md")
	requireContains(t, "README.md", readme,
		"docs/resource.md", "CONFORMANCE_PROFILE=resource", "18 stable",
		"10/15", "66.7%", "V-10", "C-V1-PROMOTE-C",
	)
	requireNotContains(t, "README.md", readme,
		"`acr`/`acr_values` are not supported yet", "35/35")
	oidc := repoFile(t, "docs/oidc-session.md")
	requireNotContains(t, "docs/oidc-session.md", oidc, "Not supported yet", "not this epic")
	requireContains(t, "docs/oidc-session.md", oidc, "docs/resource.md")
}

// TestSupportPolicyAndReleaseRunbookAreConsistent guards the G-REL.5 docs
// against reverting to a pre-release-only security policy or an inaccurate
// Postgres advisory-lock claim.
func TestSupportPolicyAndReleaseRunbookAreConsistent(t *testing.T) {
	security := repoFile(t, "SECURITY.md")
	requireContains(t, "SECURITY.md", security,
		"Security Advisories", "1.0.x", "go 1.26.x", "main", "v1.0.0")
	requireNotContains(t, "SECURITY.md", security, "There are no releases yet")

	changelog := repoFile(t, "CHANGELOG.md")
	requireContains(t, "CHANGELOG.md", changelog,
		"## [Unreleased]", "G-OIDC", "G-10", "G-11", "G-REL", "### Upgrade Notes",
		"1.26.12", "65532", "0600")
	requireNotContains(t, "CHANGELOG.md", changelog, "## [1.0.0]")

	release := repoFile(t, "docs/release.md")
	requireContains(t, "docs/release.md", release,
		"no MongoDB", "65532", "0600", "sslmode=verify-full",
		"forward-only", "gh attestation verify", "vX.Y.Z")

	requireNotContains(t, "docs/release.md", release,
		"root-owned `0600` mount fails at startup", "config loader refuses")

	observability := repoFile(t, "docs/operations-postgres-observability.md")
	requireContains(t, "docs/operations-postgres-observability.md", observability,
		"session-level advisory lock")
	requireNotContains(t, "docs/operations-postgres-observability.md", observability,
		"transaction-scoped advisory lock")

	readme := repoFile(t, "README.md")
	requireContains(t, "README.md", readme,
		"oauth2-server migrate", "oauth2-server version", "oauth2-server healthcheck",
		"docs/release.md", "internal/*", "v1.0.0")
	requireNotContains(t, "README.md", readme, "Not production-ready")

	main := repoFile(t, "cmd/oauth2-server/main.go")
	requireNotContains(t, "cmd/oauth2-server/main.go", main, "Skeleton scope")
}
