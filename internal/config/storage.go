package config

import (
	"errors"
	"os"
	"strings"
)

// StorageConfig is the storage-only configuration subset read by the
// operational CLI (migrate, healthcheck). It omits issuer, signing-key and
// session-secret requirements so a migration or status inspection can run
// without the full server configuration.
type StorageConfig struct {
	Environment     Environment
	ConformanceMode bool
	StorageDriver   string
	StorageDSN      string
}

// LoadStorage reads only OAUTH2_ENVIRONMENT, OAUTH2_STORAGE_DSN and
// OAUTH2_CONFORMANCE_MODE through getenv (os.Getenv when nil) and validates
// them with the same rules as Load's storage block. There is no
// OAUTH2_STORAGE_DRIVER variable: the driver is classified from the DSN
// scheme, exactly as in config.go. Its validation errors never quote the DSN,
// so a PostgreSQL password in the DSN cannot leak through this layer.
func LoadStorage(getenv func(string) string) (StorageConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	get := func(key string) string { return strings.TrimSpace(getenv(key)) }

	cfg := StorageConfig{
		Environment: Environment(strings.ToLower(get("OAUTH2_ENVIRONMENT"))),
		StorageDSN:  get("OAUTH2_STORAGE_DSN"),
	}

	// An unset environment is the strict one (matches config.Load).
	if cfg.Environment == "" {
		cfg.Environment = EnvProduction
	}
	switch cfg.Environment {
	case EnvDevelopment, EnvTest, EnvProduction:
	default:
		return StorageConfig{}, errors.New("OAUTH2_ENVIRONMENT must be development, test or production")
	}
	production := cfg.Environment == EnvProduction

	// Conformance mode is a strict "1", never a truthy synonym.
	switch mode := get("OAUTH2_CONFORMANCE_MODE"); mode {
	case "", "0":
	case "1":
		cfg.ConformanceMode = true
	default:
		return StorageConfig{}, errors.New("OAUTH2_CONFORMANCE_MODE must be 1 or unset")
	}

	if cfg.StorageDSN == "" {
		cfg.StorageDSN = MemoryDSN
	}
	switch {
	case strings.HasPrefix(cfg.StorageDSN, "postgres://") || strings.HasPrefix(cfg.StorageDSN, "postgresql://"):
		cfg.StorageDriver = "postgres"
		if production {
			if err := validatePostgresTLS(cfg.StorageDSN); err != nil {
				return StorageConfig{}, err
			}
		}
	case strings.Contains(cfg.StorageDSN, "://"):
		return StorageConfig{}, errors.New("OAUTH2_STORAGE_DSN has an unsupported database scheme")
	default:
		cfg.StorageDriver = "sqlite"
	}

	switch {
	case production && cfg.StorageDSN == MemoryDSN:
		return StorageConfig{}, errors.New("OAUTH2_STORAGE_DSN must be a persistent database in production")
	case production && cfg.ConformanceMode:
		return StorageConfig{}, errors.New("OAUTH2_CONFORMANCE_MODE=1 is not allowed in production")
	case cfg.ConformanceMode && cfg.StorageDSN != MemoryDSN:
		return StorageConfig{}, errors.New("OAUTH2_STORAGE_DSN must be " + MemoryDSN + " in conformance mode")
	}

	return cfg, nil
}
