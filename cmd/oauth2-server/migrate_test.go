package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/storage/migration"
)

func runMigrateCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runMigrate(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestMigrateCLIWorksWithoutServerEnv(t *testing.T) {
	t.Setenv("OAUTH2_ISSUER", "")
	t.Setenv("OAUTH2_SIGNING_KEY_FILE", "")
	t.Setenv("OAUTH2_SESSION_SECRET", "")
	dsn := filepath.Join(t.TempDir(), "m.db")
	t.Setenv("OAUTH2_STORAGE_DSN", dsn)
	t.Setenv("OAUTH2_ENVIRONMENT", "development")
	code, stdout, stderr := runMigrateCLI(t)
	if code != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	want := "driver=sqlite database_exists=true current_version=25 latest_version=25 pending=0 up_to_date=true"
	if !strings.Contains(stdout, "driver=sqlite") || !strings.Contains(stdout, "up_to_date=true") || !strings.Contains(stdout, "current_version=25") {
		t.Fatalf("stdout = %q, want %q", stdout, want)
	}
	if strings.Contains(stdout, dsn) || strings.Contains(stderr, dsn) {
		t.Fatalf("output leaked DSN")
	}
}

func TestMigrateCLIStatusNoApply(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "m.db")
	t.Setenv("OAUTH2_STORAGE_DSN", dsn)
	t.Setenv("OAUTH2_ENVIRONMENT", "development")
	// A typo'd/missing path must not masquerade as a healthy pending state:
	// --status on a missing file is an operator error (exit 1).
	code, _, stderr := runMigrateCLI(t, "--status")
	if code != 1 || !strings.Contains(stderr, "does not exist") {
		t.Fatalf("--status on missing file: exit %d, stderr %q, want exit 1", code, stderr)
	}
	// --allow-missing explicitly permits inspecting an absent database.
	code, stdout, stderr := runMigrateCLI(t, "--status", "--allow-missing")
	if code != 0 {
		t.Fatalf("--status --allow-missing: exit %d, stderr %s", code, stderr)
	}
	if !strings.Contains(stdout, "current_version=0") || !strings.Contains(stdout, "pending=25") || !strings.Contains(stdout, "database_exists=false") {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestMigrateCLIStatusExistingFile(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "m.db")
	t.Setenv("OAUTH2_STORAGE_DSN", dsn)
	t.Setenv("OAUTH2_ENVIRONMENT", "development")
	// Seed the database so --status finds an existing file.
	code, _, stderr := runMigrateCLI(t)
	if code != 0 {
		t.Fatalf("seed migrate: exit %d, stderr %s", code, stderr)
	}
	code, stdout, stderr := runMigrateCLI(t, "--status")
	if code != 0 {
		t.Fatalf("--status on existing file: exit %d, stderr %s", code, stderr)
	}
	if !strings.Contains(stdout, "up_to_date=true") {
		t.Fatalf("stdout = %q", stdout)
	}
}

func TestMigrateCLIJSONOutput(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "m.db")
	t.Setenv("OAUTH2_STORAGE_DSN", dsn)
	t.Setenv("OAUTH2_ENVIRONMENT", "development")
	code, stdout, stderr := runMigrateCLI(t, "--json")
	if code != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	var st migration.Status
	if err := json.Unmarshal([]byte(stdout), &st); err != nil {
		t.Fatalf("stdout not JSON: %v (%q)", err, stdout)
	}
	if st.Driver != "sqlite" || !st.UpToDate || st.CurrentVersion != 25 || st.Applied == nil || st.Pending == nil {
		t.Fatalf("status = %+v", st)
	}
	if strings.Count(strings.TrimSpace(stdout), "\n") != 0 {
		t.Fatalf("stdout not single line: %q", stdout)
	}
}

func TestMigrateCLIDSNOverride(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "override.db")
	t.Setenv("OAUTH2_ENVIRONMENT", "development")
	// OAUTH2_STORAGE_DSN is deliberately NOT set; --dsn drives it.
	t.Setenv("OAUTH2_STORAGE_DSN", "")
	code, stdout, stderr := runMigrateCLI(t, "--dsn", dsn)
	if code != 0 {
		t.Fatalf("exit %d, stderr %s", code, stderr)
	}
	if !strings.Contains(stdout, "up_to_date=true") {
		t.Fatalf("stdout = %q", stdout)
	}
	if _, err := os.Stat(dsn); err != nil {
		t.Fatalf("--dsn DB not created: %v", err)
	}
}

func TestMigrateCLIUsageAndConfigErrors(t *testing.T) {
	t.Setenv("OAUTH2_ENVIRONMENT", "development")
	cases := [][]string{
		{"extra"},
		{"--bogus"},
		{"--dsn", "mysql://u:***@h/db"},
		{"--timeout", "0s"},
		{"--timeout", "-1s"},
		{"--allow-missing"}, // only applies to --status
	}
	for _, args := range cases {
		code, out, _ := runMigrateCLI(t, args...)
		if code != 2 {
			t.Fatalf("args %v: exit %d, stdout %q", args, code, out)
		}
		if out != "" {
			t.Fatalf("args %v wrote stdout %q", args, out)
		}
	}
	// Conformance mode with non-:memory: DSN is refused (config validation).
	t.Setenv("OAUTH2_CONFORMANCE_MODE", "1")
	t.Setenv("OAUTH2_STORAGE_DSN", filepath.Join(t.TempDir(), "m.db"))
	if code, out, _ := runMigrateCLI(t); code != 2 || out != "" {
		t.Fatalf("conformance-file: exit %d, stdout %q", code, out)
	}
}

func TestMigrateCLIMigrationError(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "m.db")
	t.Setenv("OAUTH2_STORAGE_DSN", dsn)
	t.Setenv("OAUTH2_ENVIRONMENT", "development")
	code, _, _ := runMigrateCLI(t)
	if code != 0 {
		t.Fatalf("seed exit %d", code)
	}
	// A directory at the DSN path cannot be opened -> runtime error (exit 1).
	bad := filepath.Join(t.TempDir(), "dir.db")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runMigrateCLI(t, "--dsn", bad)
	if code != 1 || out != "" {
		t.Fatalf("directory DSN: exit %d, stdout %q", code, out)
	}
}
