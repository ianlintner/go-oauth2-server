package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func openRaw(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestMigrateAppliesEmbeddedSchemaAndIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	db := openRaw(t, path)
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 25 {
		t.Fatalf("schema_migrations rows = %d, want 25 (re-open must not re-apply)", n)
	}
	for _, table := range []string{"clients", "users", "auth_codes", "refresh_tokens", "refresh_families", "access_tokens", "device_codes", "pushed_requests", "dpop_replay", "approvals", "sessions", "session_clients", "revoked_grants", "trusted_issuers", "jwt_replays", "reauth_bindings"} {
		var name string
		if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name); err != nil {
			t.Fatalf("table %s missing: %v", table, err)
		}
	}
}

func TestMigrateRefusesDatabaseNewerThanBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	db := openRaw(t, path)
	if _, err := db.Exec(`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (999, 'from_the_future', 'x', 0)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Open = %v, want a newer-schema refusal", err)
	}
}

func TestMigrateDetectsEditedMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	db := openRaw(t, path)
	if _, err := db.Exec(`UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("Open = %v, want a checksum refusal", err)
	}
}

func TestMigrateRollsBackAFailingMigration(t *testing.T) {
	db := openRaw(t, filepath.Join(t.TempDir(), "m.db"))
	db.SetMaxOpenConns(4) // unpinned BEGIN/COMMIT diverges across a pool this size
	fsys := fstest.MapFS{
		"migrations/0001_ok.sql":  {Data: []byte(`CREATE TABLE a (x TEXT) STRICT;`)},
		"migrations/0002_bad.sql": {Data: []byte(`CREATE TABLE b (x TEXT) STRICT; THIS IS NOT SQL;`)},
	}
	err := migrate(context.Background(), db, fsys, "migrations")
	if err == nil || !strings.Contains(err.Error(), "0002") {
		t.Fatalf("migrate = %v, want a failure naming 0002", err)
	}
	// 0001 stays applied; 0002's partial CREATE TABLE b must have rolled back.
	var name string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE name='b'`).Scan(&name); err != sql.ErrNoRows {
		t.Fatalf("table b exists after a failed migration (err=%v)", err)
	}
	var applied int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("applied = %d, want 1", applied)
	}
}

func TestMigrateRejectsBadFilenames(t *testing.T) {
	db := openRaw(t, filepath.Join(t.TempDir(), "m.db"))
	for name, files := range map[string]fstest.MapFS{
		"no version": {"migrations/init.sql": {Data: []byte(`SELECT 1;`)}},
		"duplicate":  {"migrations/0001_a.sql": {Data: []byte(`SELECT 1;`)}, "migrations/0001_b.sql": {Data: []byte(`SELECT 1;`)}},
	} {
		if err := migrate(context.Background(), db, files, "migrations"); err == nil {
			t.Errorf("%s: migrate accepted it", name)
		}
	}
}

func TestFamilyAgeMigrationBackfillsExistingFamilies(t *testing.T) {
	db := openRaw(t, filepath.Join(t.TempDir(), "m.db"))
	ctx := context.Background()
	sub, err := fs.Sub(embeddedMigrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	beforeFamilyAge := fstest.MapFS{}
	entries, _ := fs.ReadDir(sub, ".")
	for _, e := range entries {
		if e.Name() < "0015" {
			b, _ := fs.ReadFile(sub, e.Name())
			beforeFamilyAge["migrations/"+e.Name()] = &fstest.MapFile{Data: b}
		}
	}
	if err := migrate(ctx, db, beforeFamilyAge, "migrations"); err != nil {
		t.Fatal(err)
	}
	const month = int64(30 * 24 * 3600 * 1e9)
	for _, r := range []struct {
		hash, fam string
		exp       int64
	}{{"a", "f1", 10 * month}, {"b", "f1", 12 * month}, {"c", "f2", 20 * month}} {
		if _, err := db.Exec(`INSERT INTO refresh_tokens (token_hash, family_id, client_id, user_id, scope, expires_at) VALUES (?, ?, 'c', 'u', 's', ?)`, r.hash, r.fam, r.exp); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrate(ctx, db, embeddedMigrations, "migrations"); err != nil {
		t.Fatal(err)
	}
	for hash, want := range map[string]int64{"a": 9 * month, "b": 9 * month, "c": 19 * month} {
		var got int64
		if err := db.QueryRow(`SELECT family_created_at FROM refresh_tokens WHERE token_hash = ?`, hash).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: family_created_at = %d, want %d", hash, got, want)
		}
	}
}

// TestAuthTimeMigrationKeepsPreExistingSessionsReadable asserts a session row
// written before auth_time existed still loads with a zero auth time (unknown).
func TestAuthTimeMigrationKeepsPreExistingSessionsReadable(t *testing.T) {
	db := openRaw(t, filepath.Join(t.TempDir(), "m.db"))
	ctx := context.Background()
	sub, err := fs.Sub(embeddedMigrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	beforeAuthTime := fstest.MapFS{}
	entries, _ := fs.ReadDir(sub, ".")
	for _, ent := range entries {
		if ent.Name() < "0020" {
			b, _ := fs.ReadFile(sub, ent.Name())
			beforeAuthTime["migrations/"+ent.Name()] = &fstest.MapFile{Data: b}
		}
	}
	if err := migrate(ctx, db, beforeAuthTime, "migrations"); err != nil {
		t.Fatal(err)
	}
	// A pre-auth_time session row: only the columns that existed before 0020.
	if _, err := db.Exec(`INSERT INTO sessions (id, public_sid, username, expires_at) VALUES ('s1', 'pub', 'alice', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db, embeddedMigrations, "migrations"); err != nil {
		t.Fatal(err)
	}
	var authTime int64
	if err := db.QueryRow(`SELECT auth_time FROM sessions WHERE id = 's1'`).Scan(&authTime); err != nil {
		t.Fatal(err)
	}
	if authTime != 0 {
		t.Fatalf("pre-existing session auth_time = %d, want 0 (unknown)", authTime)
	}
}

// TestStepUpACRMigrationKeepsPreExistingRowsReadable asserts rows written before
// the RFC 9470 step-up columns still load with the backward-compatible defaults.
func TestStepUpACRMigrationKeepsPreExistingRowsReadable(t *testing.T) {
	db := openRaw(t, filepath.Join(t.TempDir(), "m.db"))
	ctx := context.Background()
	sub, err := fs.Sub(embeddedMigrations, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	beforeStepUp := fstest.MapFS{}
	entries, _ := fs.ReadDir(sub, ".")
	for _, ent := range entries {
		if ent.Name() < "0025" {
			b, _ := fs.ReadFile(sub, ent.Name())
			beforeStepUp["migrations/"+ent.Name()] = &fstest.MapFile{Data: b}
		}
	}
	if err := migrate(ctx, db, beforeStepUp, "migrations"); err != nil {
		t.Fatal(err)
	}
	// Rows written with only the columns that existed before 0025.
	if _, err := db.Exec(`INSERT INTO users (id, username, password_hash, email, scopes) VALUES ('u1', 'alice', 'h', 'a@x', '[]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sessions (id, username, expires_at) VALUES ('s1', 'alice', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at) VALUES ('c1', 'cl', 'u1', 'https://cb', 'read', 'ch', 'S256', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO pushed_requests (uri_hash, client_id, redirect_uri, scope, state, code_challenge, nonce, expires_at) VALUES ('p1', 'cl', 'https://cb', 'read', '', 'ch', '', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO refresh_tokens (token_hash, family_id, client_id, user_id, scope, expires_at) VALUES ('r1', 'f1', 'cl', 'u1', 'read', 1)`); err != nil {
		t.Fatal(err)
	}
	if err := migrate(ctx, db, embeddedMigrations, "migrations"); err != nil {
		t.Fatal(err)
	}
	assertDefault := func(query string, want string) {
		var got string
		if err := db.QueryRow(query).Scan(&got); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		if got != want {
			t.Fatalf("%s = %q, want %q", query, got, want)
		}
	}
	assertDefault(`SELECT acr_levels FROM users WHERE id = 'u1'`, "[]")
	assertDefault(`SELECT acr FROM sessions WHERE id = 's1'`, "")
	assertDefault(`SELECT acr FROM auth_codes WHERE code_hash = 'c1'`, "")
	assertDefault(`SELECT acr_values FROM pushed_requests WHERE uri_hash = 'p1'`, "")
	assertDefault(`SELECT acr FROM refresh_tokens WHERE token_hash = 'r1'`, "")
	assertDefault(`SELECT auth_time FROM refresh_tokens WHERE token_hash = 'r1'`, "0")
}

// TestMigrateRejectsChecksumMismatchBeforeApplyingPending: noncontiguous
// history rejects before applying the pending migration.
func TestMigrateRejectsChecksumMismatchBeforeApplyingPending(t *testing.T) {
	db := openRaw(t, filepath.Join(t.TempDir(), "m.db"))
	ctx := context.Background()
	fsys := fstest.MapFS{
		"migrations/0001_a.sql": {Data: []byte(`CREATE TABLE t1 (x TEXT) STRICT;`)},
		"migrations/0002_b.sql": {Data: []byte(`CREATE TABLE t2 (x TEXT) STRICT;`)},
		"migrations/0003_c.sql": {Data: []byte(`CREATE TABLE t3 (x TEXT) STRICT;`)},
	}
	sum := sha256.Sum256([]byte(`CREATE TABLE t1 (x TEXT) STRICT;`))
	cs := hex.EncodeToString(sum[:])
	if _, err := db.Exec(schemaMigrationsTable); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (1, 'a', '` + cs + `', 0)`,
		`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (3, 'c', 'tampered', 0)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrate(ctx, db, fsys, "migrations"); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("migrate = %v, want a checksum refusal", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = 2`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("version 2 was applied before the mismatch was detected (rows=%d, err=%v)", n, err)
	}
}

func TestOpenConcurrentSameFile(t *testing.T) {
	if os.Getenv("OAUTH2_XPROC_HELPER") == "1" {
		s, err := Open(os.Getenv("OAUTH2_XPROC_DSN"))
		if err != nil {
			t.Fatalf("child Open: %v", err)
		}
		_ = s.Close()
		return
	}
	path := filepath.Join(t.TempDir(), "m.db")
	// A concurrent subprocess proves cross-process busy_timeout serialization.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run", "^TestOpenConcurrentSameFile$")
	cmd.Env = append(os.Environ(), "OAUTH2_XPROC_HELPER=1", "OAUTH2_XPROC_DSN="+path)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	const n = 8
	done := make(chan error, n)
	for range n {
		go func() {
			s, err := Open(path)
			if err == nil {
				err = s.Close()
			}
			done <- err
		}()
	}
	for range n {
		if err := <-done; err != nil {
			t.Fatalf("concurrent Open: %v", err)
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("subprocess: %v", err)
	}
	db := openRaw(t, path)
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil || count != 25 {
		t.Fatalf("schema_migrations rows = %d (err=%v), want 25", count, err)
	}
}

func TestStatusMemoryDSN(t *testing.T) {
	st, err := Status(context.Background(), MemoryDSN)
	if err != nil || st.Driver != "sqlite" || st.DatabaseExists || len(st.Applied) != 0 || len(st.Pending) != 25 || st.Pending == nil || st.Applied == nil {
		t.Fatalf("Status(:memory:) = %+v, err=%v", st, err)
	}
}

// TestOpenContextHonorsCancellation asserts the context is threaded through
// Open, so a caller (migrate --timeout) can bound the connection/migration
// work rather than relying on Open's internal context.Background.
func TestOpenContextHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	if _, err := OpenContext(ctx, filepath.Join(t.TempDir(), "m.db")); err == nil {
		t.Fatal("OpenContext(cancelled) succeeded, want an error")
	}
}

func TestStatusMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "db.sqlite")
	st, err := Status(context.Background(), path)
	if err != nil || st.DatabaseExists {
		t.Fatalf("Status(missing) = %+v, err=%v", st, err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			t.Fatalf("Status created %s", path+suffix)
		}
	}
	if _, err := Status(context.Background(), t.TempDir()); err == nil {
		t.Fatal("Status(directory) succeeded, want error")
	}
	if _, err := Status(context.Background(), ""); err == nil {
		t.Fatal("Status(\"\") succeeded, want error")
	}
}

func TestStatusPendingToUpToDate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	db := openRaw(t, path)
	if _, err := db.Exec(`CREATE TABLE foo (x TEXT)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	st, err := Status(context.Background(), path)
	if err != nil || !st.DatabaseExists || st.CurrentVersion != 0 || len(st.Applied) != 0 || len(st.Pending) != 25 {
		t.Fatalf("Status(empty) = %+v, err=%v", st, err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	st, err = Status(context.Background(), path)
	if err != nil || !st.UpToDate || len(st.Pending) != 0 || st.CurrentVersion != 25 || st.LatestVersion != 25 {
		t.Fatalf("Status(current) = %+v, err=%v", st, err)
	}
}

func TestStatusTamperedChecksumAndFutureVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	db := openRaw(t, path)
	if _, err := db.Exec(`UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Status(context.Background(), path); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("Status(tampered) = %v, want checksum refusal", err)
	}
	path2 := filepath.Join(t.TempDir(), "m2.db")
	s2, err := Open(path2)
	if err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()
	db2 := openRaw(t, path2)
	if _, err := db2.Exec(`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (999, 'future', 'x', 0)`); err != nil {
		t.Fatal(err)
	}
	_ = db2.Close()
	if _, err := Status(context.Background(), path2); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("Status(future) = %v, want newer refusal", err)
	}
}
func TestStatusLiveWALStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, err := os.Stat(path + "-wal"); err != nil {
		t.Fatalf("expected a live -wal sidecar: %v", err)
	}
	st, err := Status(context.Background(), path)
	if err != nil || !st.UpToDate || st.CurrentVersion != 25 {
		t.Fatalf("Status(live WAL) = %+v, err=%v", st, err)
	}
}

func TestStatusPathWithQuestionAndPercent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "we?ird%name.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if st, err := Status(context.Background(), path); err != nil || !st.UpToDate {
		t.Fatalf("Status(path with ? and percent) = %+v, err=%v", st, err)
	}
}
