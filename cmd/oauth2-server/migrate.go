package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/config"
	"github.com/ianlintner/go-oauth2-server/internal/storage/migration"
	"github.com/ianlintner/go-oauth2-server/internal/storage/postgres"
	"github.com/ianlintner/go-oauth2-server/internal/storage/sqlite"
)

// runMigrate implements `oauth2-server migrate [--status] [--json] [--dsn DSN]
// [--allow-missing] [--timeout DUR]`.
// Exit codes: 0 success (including --status with pending migrations), 2
// usage/flag/positional/config errors, 1 runtime/DB/migration/checksum errors.
func runMigrate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	statusFlag := fs.Bool("status", false, "read-only status; do not apply pending migrations")
	jsonFlag := fs.Bool("json", false, "emit a single-line JSON status object")
	dsnFlag := fs.String("dsn", "", "storage DSN (overrides OAUTH2_STORAGE_DSN)")
	allowMissingFlag := fs.Bool("allow-missing", false, "with --status, report a missing SQLite database instead of failing")
	timeoutFlag := fs.Duration("timeout", 10*time.Second, "bound on connecting to the database (status and migrate)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "migrate: unexpected arguments: %v\n", fs.Args())
		return 2
	}
	if *timeoutFlag <= 0 {
		fmt.Fprintln(stderr, "migrate: --timeout must be greater than zero")
		return 2
	}
	if *allowMissingFlag && !*statusFlag {
		fmt.Fprintln(stderr, "migrate: --allow-missing only applies to --status")
		return 2
	}

	// When --dsn is set, override OAUTH2_STORAGE_DSN while preserving every
	// environment, scheme, TLS and conformance check config.LoadStorage applies.
	getenv := os.Getenv
	if *dsnFlag != "" {
		getenv = func(key string) string {
			if key == "OAUTH2_STORAGE_DSN" {
				return *dsnFlag
			}
			return os.Getenv(key)
		}
	}
	cfg, err := config.LoadStorage(getenv)
	if err != nil {
		fmt.Fprintf(stderr, "migrate: %v\n", err)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()
	var st migration.Status
	if *statusFlag {
		st, err = readStatus(ctx, cfg.StorageDriver, cfg.StorageDSN)
	} else {
		st, err = applyAndReadStatus(ctx, cfg.StorageDriver, cfg.StorageDSN)
	}
	if err != nil {
		fmt.Fprintf(stderr, "migrate: %v\n", err)
		return 1
	}
	// A typo'd SQLite path must not masquerade as a healthy pending state:
	// sqlite.Status reports DatabaseExists=false for a missing file, so surface
	// that as an operator error unless --allow-missing explicitly permits
	// inspecting an absent database. Postgres and :memory: are unaffected.
	if *statusFlag && !*allowMissingFlag && cfg.StorageDriver == "sqlite" && cfg.StorageDSN != sqlite.MemoryDSN && !st.DatabaseExists {
		fmt.Fprintf(stderr, "migrate: database file %q does not exist (use --allow-missing to inspect an absent database)\n", cfg.StorageDSN)
		return 1
	}

	if *jsonFlag {
		raw, err := json.Marshal(st)
		if err != nil {
			fmt.Fprintf(stderr, "migrate: encode status: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(raw))
		return 0
	}
	fmt.Fprintf(stdout,
		"driver=%s database_exists=%t current_version=%d latest_version=%d pending=%d up_to_date=%t\n",
		st.Driver, st.DatabaseExists, st.CurrentVersion, st.LatestVersion, len(st.Pending), st.UpToDate)
	return 0
}

func applyAndReadStatus(ctx context.Context, driver, dsn string) (migration.Status, error) {
	switch driver {
	case "postgres":
		s, err := postgres.OpenContext(ctx, dsn)
		if err != nil {
			return migration.Status{}, err
		}
		defer s.Close()
		return postgres.Status(ctx, dsn)
	case "sqlite":
		s, err := sqlite.OpenContext(ctx, dsn)
		if err != nil {
			return migration.Status{}, err
		}
		defer s.Close()
		return sqlite.Status(ctx, dsn)
	default:
		return migration.Status{}, fmt.Errorf("unsupported storage driver %q", driver)
	}
}

func readStatus(ctx context.Context, driver, dsn string) (migration.Status, error) {
	switch driver {
	case "postgres":
		return postgres.Status(ctx, dsn)
	case "sqlite":
		return sqlite.Status(ctx, dsn)
	default:
		return migration.Status{}, fmt.Errorf("unsupported storage driver %q", driver)
	}
}
