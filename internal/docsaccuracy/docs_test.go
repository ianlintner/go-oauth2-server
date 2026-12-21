// Package docs_test guards the documentation claims that were reverted by the
// conflict resolution in PR #55's merge commit ee188b6. The review found that
// CI's green checks did not catch docs drifting out of sync with the code, so
// these tests assert that the corrected wording from #57 (main 323e574) stays
// in place and agrees with the implementation and the authoritative pin.
package docs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const repoRoot = "../.."

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

func requireContains(t *testing.T, name, body string, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if !strings.Contains(body, fragment) {
			t.Errorf("%s must still say %q", name, fragment)
		}
	}
}

func requireNotContains(t *testing.T, name, body string, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if strings.Contains(body, fragment) {
			t.Errorf("%s must not say %q", name, fragment)
		}
	}
}

func TestREADMEClaimsImplementedExtensionsAndMountedRoutes(t *testing.T) {
	readme := readRepoFile(t, "README.md")
	requireContains(t, "README.md", readme,
		"## Signing algorithm",
		"JAR (RFC 9101 request objects) and RAR (RFC 9396 `authorization_details`) are implemented in `jar.go`/`rar.go` and advertised in discovery",
		"/oauth/logout",
		"/connect/register",
		"/connect/register/{id}",
		"/healthz",
		"/health",
		"/ready",
		"/metrics",
		"/events/health",
		"/auth/login/{provider}",
		"/auth/callback/{provider}",
		"/conformance/storage-fault",
		"POST /conformance/rotate-signing-key", "docs/hardening.md",
	)
	requireNotContains(t, "README.md", readme,
		"JAR, RAR, client assertions (RFC 9101/9396/7523) are not implemented",
		"operations-ratchet.txt",
		"ratcheted G-06 harness slice",
	)
}

func TestHardeningDocsCoverRotationAndDeferrals(t *testing.T) {
	const path = "docs/hardening.md"
	body := readRepoFile(t, path)
	requireContains(t, path, body,
		"RFC 9207", "form_post", "Cache-Control: public, max-age=300",
		"RSA-3072", "2048-bit", "v1 JSON keyring", "oauth2-server rotate-key",
		"POST /conformance/rotate-signing-key", "key-rotation", "36/42", "22/22", "18/18",
		"6 deferred", "C-V1-PROMOTE-C",
		"rsa-3072-default", "prefer-ec-eddsa", "pq-default-server-created",
		"cross-jwt-confusion", "refresh-and-id-token-not-bearer",
		"kid-unique-across-rotation", "new-tokens-use-new-kid",
		"old-key-published-during-grace", "old-key-retired-after-grace")
	// The rotation and rsa-3072-default scenarios are SHOULD-level evidence,
	// not part of the 18-element MUST/MUST NOT set at d033aeb.
	requireNotContains(t, path, body,
		"cover **18/18 MUST/MUST NOT**",
		"18/18 pass includes all four",
		"including all 18/18 MUST/MUST NOT Go")
}

func TestExtendedGrantsDocsSayJARAndRARAreImplemented(t *testing.T) {
	body := readRepoFile(t, "docs/extended-grants.md")
	requireContains(t, "docs/extended-grants.md", body,
		"JAR (RFC 9101) and RAR (RFC 9396) are implemented in",
		"Client assertions (RFC 7523 `private_key_jwt` / `client_secret_jwt`)",
		"are implemented as well",
	)
	requireNotContains(t, "docs/extended-grants.md", body,
		"JAR, RAR, client assertions (RFC 9101/9396/7523) are\n  not implemented",
	)
}

func TestConformanceManifestDoesNotMisstateThePin(t *testing.T) {
	manifest := readRepoFile(t, "conformance.yaml")
	contract := readRepoFile(t, "conformance-contract.yaml")

	requireNotContains(t, "conformance.yaml", manifest,
		"also pinned in conformance-contract.yaml",
		"b7620924068f32c8800cb23c8d47b6c1b2b6c583",
		"pins a newer revision",
	)
	requireContains(t, "conformance.yaml", manifest,
		"Both this manifest and conformance-contract.yaml name the same authoritative",
	)

	// The authoritative pin must really be the short SHA cited by the docs.
	var authoritative string
	for _, line := range strings.Split(contract, "\n") {
		if strings.HasPrefix(line, "commit:") {
			authoritative = strings.TrimSpace(strings.TrimPrefix(line, "commit:"))
			break
		}
	}
	if !strings.HasPrefix(authoritative, "d033aeb") {
		t.Fatalf("conformance-contract.yaml pin = %q, want d033aeb...", authoritative)
	}
	if !strings.Contains(manifest, authoritative[:7]) {
		t.Errorf("conformance.yaml must name the authoritative pin %s", authoritative[:7])
	}
	doc := readRepoFile(t, "docs/sender-constrained.md")
	if !strings.Contains(doc, authoritative[:7]) {
		t.Errorf("docs/sender-constrained.md must name the authoritative pin %s", authoritative[:7])
	}
}

func TestSenderConstrainedDocsUseAuthoritativeStableScenarios(t *testing.T) {
	doc := readRepoFile(t, "docs/sender-constrained.md")
	requireContains(t, "docs/sender-constrained.md", doc,
		"Pinned contract: `d033aeb`",
		"the authoritative pin used by CI",
		"12 are `stable` at `d033aeb`",
		"8 DPoP scenarios:",
		"4 mTLS scenarios:",
		"tls-client-auth-dn",
		"All four\n`sender-constrained.mtls.*` fixtures are `stable`",
	)
	requireNotContains(t, "docs/sender-constrained.md", doc,
		"Pinned contract: `b762092`",
		"7 DPoP scenarios below are exercised",
		"mTLS transport missing",
	)
}

func TestOIDCSessionDocsRecordSessionSemantics(t *testing.T) {
	doc := readRepoFile(t, "docs/oidc-session.md")
	requireContains(t, "docs/oidc-session.md", doc,
		"Pinned contract: `d033aeb`",
		"`auth_time`",
		"`max_age`",
		"`prompt`",
		"`acr` / `acr_values`",
		"`oidc-basic.prompt.max-age-and-auth-time`",
		"Preservation, not a one-shot strip",
		"PAR",
		"G-11",
		"access_denied",
		"19 scenarios selected",
	)
	requireNotContains(t, "docs/oidc-session.md", doc,
		"stripped one-shot from the post-login return query",
	)
}

func TestOperationsClaimUsesFullTreeAndHonestDraftGaps(t *testing.T) {
	manifest := readRepoFile(t, "conformance.yaml")
	requireContains(t, "conformance.yaml", manifest,
		"profiles: [core, token-lifecycle, oidc-basic, extended-grants, sender-constrained, operations, hardening, resource]",
		"deviations: []",
		"All 15 stable",
		"9 persistence/* drafts",
		"G-OPS-PERSIST",
		"post-login-redirect-validated",
		"callback-success-with-mock-idp",
		"ready-503-when-storage-unhealthy",
		"d033aeb5e9c000a143511317d9306d419a8252a3",
	)

	runner := readRepoFile(t, "scripts/conformance-run.sh")
	requireContains(t, "scripts/conformance-run.sh", runner,
		`cp -R "$contract_dir/scenarios/." "$work/scenarios/"`,
		"Operations runs the full contract operations/ tree",
		"CONFORMANCE_REPORT_PATH requires a single profile",
		"CONFORMANCE_REPORT_PATH and OAUTH2_CONFORMANCE_LOGOUT_REPORT_DIR are mutually exclusive",
		`--report "$CONFORMANCE_REPORT_PATH"`,
	)
	requireNotContains(t, "scripts/conformance-run.sh", runner,
		"operations-ratchet.txt", "ratcheted", "Ratchet:",
	)
	if _, err := os.Stat(filepath.Join(repoRoot, "conformance/operations-ratchet.txt")); err == nil {
		t.Error("conformance/operations-ratchet.txt must be removed with the claim")
	}

	observability := readRepoFile(t, "docs/operations-postgres-observability.md")
	requireContains(t, "docs/operations-postgres-observability.md", observability,
		"GET /health", "GET /ready", "GET /metrics", "GET /events/health",
		"GET /auth/login/{provider}", "GET /auth/callback/{provider}",
		"POST /conformance/storage-fault", "15 stable scenarios",
	)
	requireNotContains(t, "docs/operations-postgres-observability.md", observability,
		"no stable `operations` profile", "does not claim that profile",
	)
}

func TestHardeningClaimRecordsMeasuredCountsAndDenominator(t *testing.T) {
	manifest := readRepoFile(t, "conformance.yaml")
	requireContains(t, "conformance.yaml", manifest,
		"profiles: [core, token-lifecycle, oidc-basic, extended-grants, sender-constrained, operations, hardening, resource]",
		"d033aeb5e9c000a143511317d9306d419a8252a3", "deviations: []",
		"42 executed", "22 `stable`", "36/42", "22/22", "18/18", "6 deferred",
		"10/18", "V-10", "C-V1-PROMOTE-C",
		"prefer-ec-eddsa", "pq-default-server-created", "cross-jwt-confusion",
		"kid-unique-across-rotation", "old-key-published-during-grace", "new-tokens-use-new-kid",
		"old-key-retired-after-grace",
		"hardening.key-strength."+"rsa-3072-default", "refresh-and-id-token-not-bearer",
		"level: SHOULD", "draft/SHOULD passes are evidence, not MUST-stable",
	)
	requireNotContains(t, "conformance.yaml", manifest,
		"including all 18/18 MUST/MUST NOT Go", "18/18 pass includes all four")

	doc := readRepoFile(t, "docs/hardening.md")
	requireContains(t, "docs/hardening.md", doc,
		"Pinned contract: `d033aeb`", "claimed", "42 executed", "22 stable",
		"36/42", "22/22", "18/18", "6 deferred", "10/18", "V-10", "C-V1-PROMOTE-C",
		"prefer-ec-eddsa", "pq-default-server-created", "cross-jwt-confusion",
		"kid-unique-across-rotation", "new-tokens-use-new-kid",
		"old-key-published-during-grace", "old-key-retired-after-grace",
		"CONFORMANCE_PROFILE=hardening", "CONFORMANCE_REPORT_PATH",
		"jq -e", "go test -race",
		"level: SHOULD", "8 remaining\nMUST/MUST NOT",
		"evidence only, not MUST-stable coverage",
	)
	requireNotContains(t, "docs/hardening.md", doc,
		"cover **18/18 MUST/MUST NOT**", "18/18 pass includes all four")
	readme := readRepoFile(t, "README.md")
	requireContains(t, "README.md", readme,
		"core, token-lifecycle, oidc-basic, extended-grants, sender-constrained, operations and hardening, and resource",
		"docs/hardening.md", "22 stable", "10/18", "V-10",
	)
}

// TestResourceClaimRecordsMeasuredCountsAndDenominator guards the B3 two-stage
// claim: the resource profile is claimed only with the honest MUST-stable
// denominator recorded in conformance.yaml, docs/resource.md and README.md.
func TestResourceClaimRecordsMeasuredCountsAndDenominator(t *testing.T) {
	manifest := readRepoFile(t, "conformance.yaml")
	requireContains(t, "conformance.yaml", manifest,
		"profiles: [core, token-lifecycle, oidc-basic, extended-grants, sender-constrained, operations, hardening, resource]",
		"d033aeb5e9c000a143511317d9306d419a8252a3", "deviations: []",
		"35 executed", "34/35", "0 fail", "1 deferred",
		"client-credentials-invalid-target-unregistered", "18/18", "10/15", "66.7%",
		"V-10", "C-V1-PROMOTE-C", "docs/resource.md",
		"protected-resource-registry", "fail-closed", "OAUTH2_CONFORMANCE_MODE=1",
		"empty allow-list", "allowed_clients list is enforced", "no such ACL check",
	)
	requireNotContains(t, "conformance.yaml", manifest,
		"while still requiring", "non-empty c.Resources", "every resource must satisfy",
	)

	doc := readRepoFile(t, "docs/resource.md")
	requireContains(t, "docs/resource.md", doc,
		"Pinned contract: `d033aeb`", "claimed", "two-stage",
		"35 executed", "34/35", "18/18", "1 deferred",
		"client-credentials-invalid-target-unregistered", "10/15", "66.7%",
		"V-10", "C-V1-PROMOTE-C", "CONFORMANCE_PROFILE=resource", "jq -e",
		"RFC 9728", "RFC 9701", "RFC 8707", "RFC 9470",
		"fail-closed", "OAUTH2_CONFORMANCE_MODE=1", "protected-resource-registry",
		"empty", "If a matching `protected_resources[]` entry exists",
		"enforced in both modes", "no such ACL check",
	)
	requireNotContains(t, "docs/resource.md", doc,
		"must still be non-empty", "every resource must satisfy",
	)

	readme := readRepoFile(t, "README.md")
	requireContains(t, "README.md", readme,
		"docs/resource.md", "CONFORMANCE_PROFILE=resource",
		"18 stable", "10/15", "66.7%", "V-10", "C-V1-PROMOTE-C",
	)
	requireNotContains(t, "README.md", readme,
		"`acr`/`acr_values` are not supported yet",
	)
	oidc := readRepoFile(t, "docs/oidc-session.md")
	requireNotContains(t, "docs/oidc-session.md", oidc,
		"Not supported yet", "not this epic",
	)
	requireContains(t, "docs/oidc-session.md", oidc, "docs/resource.md")
}

func TestDocsClaimsMatchImplementation(t *testing.T) {
	server := readRepoFile(t, "internal/server/server.go")
	for _, route := range []string{"/oauth/logout", "/connect/register", "/healthz", "/health", "/ready", "/metrics"} {
		if !strings.Contains(server, route) {
			t.Errorf("server.go no longer mounts %s; README claim would be stale", route)
		}
	}
	discovery := readRepoFile(t, "internal/server/oauth.go")
	for _, field := range []string{"request_parameter_supported", "authorization_details_types_supported"} {
		if !strings.Contains(discovery, field) {
			t.Errorf("discovery no longer advertises %s; docs claim would be stale", field)
		}
	}
	for _, file := range []string{
		"internal/authcode/jar.go", "internal/authcode/rar.go", "internal/authcode/jwtbearer.go",
		"internal/authcode/client_secret_jwt.go", "internal/server/protected_resource.go",
		"internal/token/introspect_jwt.go", "internal/authcode/resource.go",
		"internal/authcode/stepup.go", "internal/server/conformance_stepup.go",
	} {
		if _, err := os.Stat(filepath.Join(repoRoot, file)); err != nil {
			t.Errorf("implementation file %s missing; docs claim would be stale: %v", file, err)
		}
	}
	protected := readRepoFile(t, "internal/server/protected_resource.go")
	for _, route := range []string{"/.well-known/oauth-protected-resource", "/conformance/protected"} {
		if !strings.Contains(server, route) && !strings.Contains(protected, route) {
			t.Errorf("server no longer mounts %s; docs/resource.md claim would be stale", route)
		}
	}
	for _, field := range []string{"introspection_signing_alg_values_supported", "acr_values_supported"} {
		if !strings.Contains(discovery, field) {
			t.Errorf("discovery no longer advertises %s; docs/resource.md claim would be stale", field)
		}
	}
}

// TestReleaseDocsStateDeploymentAndRecoveryFacts guards the release runbook
// against silently losing the operational facts that container and upgrade
// procedures depend on.
func TestReleaseDocsStateDeploymentAndRecoveryFacts(t *testing.T) {
	const path = "docs/release.md"
	body := readRepoFile(t, path)
	requireContains(t, path, body,
		"65532", "0600", "sslmode", "forward-only", "gh attestation verify",
		"SQLite", "PostgreSQL", "no MongoDB", "distroless",
		"migrate --status", "container-smoke.sh", "release-gate.sh",
	)
	requireNotContains(t, path, body, "transaction-scoped advisory lock",
		"root-owned `0600` mount fails at startup", "config loader refuses")
}

func TestReleaseKeyPermissionClaimMatchesConfigLoader(t *testing.T) {
	body := readRepoFile(t, "docs/release.md")
	requireContains(t, "docs/release.md", body,
		"does **not** check ownership", "fails at read time")

	// Source of truth: the loader checks only permission bits. If an ownership
	// check is ever added, the runbook's mechanism claim must be updated too.
	config := readRepoFile(t, "internal/config/config.go")
	requireContains(t, "internal/config/config.go", config,
		"perm&0o077 != 0", "info.Mode().Perm()&0o077 != 0")
	requireNotContains(t, "internal/config/config.go", config,
		"must be owned by UID", "must be owned by the container user")
}

func TestPostgresObservabilityStatesSessionLevelLock(t *testing.T) {
	const path = "docs/operations-postgres-observability.md"
	body := readRepoFile(t, path)
	requireContains(t, path, body,
		"session-level advisory lock", "pg_advisory_lock",
		"oauth2-server migrate --status", "docs/release.md",
	)
	requireNotContains(t, path, body, "transaction-scoped advisory lock")
}

func TestSecurityPolicyDoesNotClaimShippedV1(t *testing.T) {
	body := readRepoFile(t, "SECURITY.md")
	requireContains(t, "SECURITY.md", body,
		"Security Advisories", "1.0.x", "v1.0.0", "main", "go 1.26.x",
	)
	requireNotContains(t, "SECURITY.md", body,
		"v1.0.0 has been released", "v1.0.0 is available", "There are no releases yet",
	)
}

func TestReadmeDocumentsOperationalCommandsAndReleaseRunbook(t *testing.T) {
	body := readRepoFile(t, "README.md")
	requireContains(t, "README.md", body,
		"oauth2-server migrate", "oauth2-server version", "oauth2-server healthcheck",
		"docs/release.md", "public contract", "v1.0.0",
	)
	requireNotContains(t, "README.md", body, "Not production-ready")
}

func TestMainDoesNotRetainSkeletonScopeMarker(t *testing.T) {
	requireNotContains(t, "cmd/oauth2-server/main.go",
		readRepoFile(t, "cmd/oauth2-server/main.go"), "Skeleton scope")
}
