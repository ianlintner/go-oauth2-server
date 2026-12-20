package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	mig "github.com/ianlintner/go-oauth2-server/internal/storage/migration"
)

//go:embed migrations/*.sql
var embeddedMigrations embed.FS

type migration struct {
	version  int
	name     string
	sql      string
	checksum string
}

const schemaMigrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL) STRICT`

const editedMigrationErr = "checksum differs from the applied one; applied migrations must not be edited"

// migrate applies pending migrations, validating all applied checksums first.
func migrate(ctx context.Context, db *sql.DB, fsys fs.FS, dir string) error {
	migs, err := loadMigrations(fsys, dir)
	if err != nil {
		return err
	}
	// Pin one connection: the DSN's _txlock=immediate only makes BeginTx issue
	// BEGIN IMMEDIATE when BEGIN/COMMIT stay on one connection.
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("borrow connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, schemaMigrationsTable); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return err
	}
	known := make(map[int]migration, len(migs))
	for _, m := range migs {
		known[m.version] = m
	}
	for version, sum := range applied {
		m, ok := known[version]
		if !ok {
			return fmt.Errorf("database schema version %d is newer than this binary supports; refusing to start", version)
		}
		if sum != m.checksum {
			return fmt.Errorf("migration %04d_%s: %s", m.version, m.name, editedMigrationErr)
		}
	}
	for _, m := range migs {
		if _, done := applied[m.version]; done {
			continue
		}
		if err := applyMigration(ctx, conn, m); err != nil {
			return fmt.Errorf("migration %04d_%s: %w", m.version, m.name, err)
		}
	}
	return nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func appliedMigrations(ctx context.Context, q querier) (map[int]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT version, checksum FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("read schema_migrations: %w", err)
	}
	defer rows.Close()
	applied := map[int]string{}
	for rows.Next() {
		var v int
		var sum string
		if err := rows.Scan(&v, &sum); err != nil {
			return nil, err
		}
		applied[v] = sum
	}
	return applied, rows.Err()
}

// applyMigration runs one migration in its own BEGIN IMMEDIATE transaction
// (via the DSN's _txlock=immediate), re-checking the version inside it.
func applyMigration(ctx context.Context, conn *sql.Conn, m migration) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var recorded string
	err = tx.QueryRowContext(ctx, `SELECT checksum FROM schema_migrations WHERE version = ?`, m.version).Scan(&recorded)
	if err != sql.ErrNoRows {
		if err != nil {
			return err
		}
		if recorded != m.checksum {
			return errors.New(editedMigrationErr)
		}
		return nil // already applied with a matching checksum
	}
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`,
		m.version, m.name, m.checksum, time.Now().UTC().UnixNano()); err != nil {
		return err
	}
	return tx.Commit()
}

func loadMigrations(fsys fs.FS, dir string) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("read migrations: %w", err)
	}
	var out []migration
	seen := map[int]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		prefix, name, ok := strings.Cut(strings.TrimSuffix(e.Name(), ".sql"), "_")
		version, convErr := strconv.Atoi(prefix)
		if !ok || convErr != nil || version <= 0 || name == "" {
			return nil, fmt.Errorf("migration file %q must be named NNNN_description.sql", e.Name())
		}
		if prev, dup := seen[version]; dup {
			return nil, fmt.Errorf("migration version %d is used by both %q and %q", version, prev, e.Name())
		}
		seen[version] = e.Name()
		body, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", e.Name(), err)
		}
		sum := sha256.Sum256(body)
		out = append(out, migration{version: version, name: name, sql: string(body), checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// Status inspects a database read-only (point-in-time; no files, no locks).
func Status(ctx context.Context, dsn string) (mig.Status, error) {
	all, err := loadMigrations(embeddedMigrations, "migrations")
	if err != nil {
		return mig.Status{}, err
	}
	versions := make([]int, 0, len(all))
	for _, m := range all {
		versions = append(versions, m.version)
	}
	latest := all[len(all)-1].version // loadMigrations sorts ascending
	pendingAll := func(exists bool) mig.Status {
		return mig.Status{Driver: "sqlite", DatabaseExists: exists, LatestVersion: latest, Applied: []int{}, Pending: versions}
	}
	if dsn == "" {
		return mig.Status{}, errors.New("sqlite: empty DSN")
	}
	if dsn == MemoryDSN {
		return pendingAll(false), nil
	}
	info, err := os.Stat(dsn)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pendingAll(false), nil
		}
		return mig.Status{}, fmt.Errorf("sqlite: stat %q: %w", dsn, err)
	}
	if info.IsDir() {
		return mig.Status{}, fmt.Errorf("sqlite: %q is a directory", dsn)
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	if _, walErr := os.Stat(dsn + "-wal"); walErr == nil {
		q.Set("mode", "ro") // live WAL: read committed frames, wait for writers
	} else if errors.Is(walErr, os.ErrNotExist) {
		q.Set("mode", "ro")
		q.Set("immutable", "1") // cleanly closed: create no sidecars
	} else {
		return mig.Status{}, fmt.Errorf("sqlite: stat %q-wal: %w", dsn, walErr)
	}
	db, err := sql.Open("sqlite", fileURI(dsn, q))
	if err != nil {
		return mig.Status{}, fmt.Errorf("sqlite: open: %w", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return mig.Status{}, fmt.Errorf("sqlite: ping: %w", err)
	}
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&exists); err != nil {
		return mig.Status{}, fmt.Errorf("sqlite: probe schema_migrations: %w", err)
	}
	if exists == 0 {
		return pendingAll(true), nil
	}
	applied, err := appliedMigrations(ctx, db)
	if err != nil {
		return mig.Status{}, err
	}
	known := make(map[int]migration, len(all))
	for _, m := range all {
		known[m.version] = m
	}
	appliedIDs := make([]int, 0, len(applied))
	for v, sum := range applied {
		m, ok := known[v]
		if !ok {
			return mig.Status{}, fmt.Errorf("database schema version %d is newer than this binary supports", v)
		}
		if sum != m.checksum {
			return mig.Status{}, fmt.Errorf("migration %04d_%s: %s", m.version, m.name, editedMigrationErr)
		}
		appliedIDs = append(appliedIDs, v)
	}
	sort.Ints(appliedIDs)
	pending := make([]int, 0, len(versions))
	for _, v := range versions {
		if _, done := applied[v]; !done {
			pending = append(pending, v)
		}
	}
	current := 0
	if n := len(appliedIDs); n > 0 {
		current = appliedIDs[n-1]
	}
	return mig.Status{Driver: "sqlite", DatabaseExists: true, CurrentVersion: current, LatestVersion: latest, Applied: appliedIDs, Pending: pending, UpToDate: len(pending) == 0}, nil
}
