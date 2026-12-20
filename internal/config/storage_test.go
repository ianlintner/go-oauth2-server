package config_test

import (
	"strings"
	"testing"

	"github.com/ianlintner/go-oauth2-server/internal/config"
)

func TestLoadStorageWorksWithoutServerEnv(t *testing.T) {
	cfg, err := config.LoadStorage(env(map[string]string{"OAUTH2_ENVIRONMENT": "development"}))
	if err != nil {
		t.Fatalf("LoadStorage: %v", err)
	}
	if cfg.Environment != config.EnvDevelopment || cfg.StorageDSN != config.MemoryDSN || cfg.StorageDriver != "sqlite" {
		t.Fatalf("LoadStorage = %+v", cfg)
	}
}

func TestLoadStorageDefaults(t *testing.T) {
	def, err := config.LoadStorage(env(map[string]string{"OAUTH2_STORAGE_DSN": "/tmp/x.db"}))
	if err != nil || def.Environment != config.EnvProduction || def.StorageDriver != "sqlite" {
		t.Fatalf("default LoadStorage = %+v, %v", def, err)
	}
	cfg, err := config.LoadStorage(env(map[string]string{"OAUTH2_ENVIRONMENT": "test"}))
	if err != nil || cfg.StorageDSN != config.MemoryDSN {
		t.Fatalf("test LoadStorage = %+v, %v", cfg, err)
	}
	if _, err := config.LoadStorage(env(map[string]string{"OAUTH2_ENVIRONMENT": "staging"})); err == nil {
		t.Fatal("unknown environment accepted")
	}
}

func TestLoadStorageClassifier(t *testing.T) {
	tests := []struct {
		dsn    string
		driver string
		errSub string
	}{
		{"postgres://u:p@h/db?sslmode=require", "postgres", ""},
		{"/tmp/x.db", "sqlite", ""},
		{"mysql://u:p@h/db", "", "unsupported database scheme"},
	}
	for _, tt := range tests {
		cfg, err := config.LoadStorage(env(map[string]string{
			"OAUTH2_ENVIRONMENT": "development", "OAUTH2_STORAGE_DSN": tt.dsn,
		}))
		if tt.errSub != "" {
			if err == nil || !strings.Contains(err.Error(), tt.errSub) {
				t.Fatalf("dsn %q: err = %v, want %q", tt.dsn, err, tt.errSub)
			}
			continue
		}
		if err != nil || cfg.StorageDriver != tt.driver {
			t.Fatalf("dsn %q: cfg = %+v, err = %v", tt.dsn, cfg, err)
		}
	}
}

func TestLoadStorageConformanceModeRules(t *testing.T) {
	if _, err := config.LoadStorage(env(map[string]string{
		"OAUTH2_ENVIRONMENT": "development", "OAUTH2_CONFORMANCE_MODE": "1", "OAUTH2_STORAGE_DSN": "/tmp/x.db",
	})); err == nil || !strings.Contains(err.Error(), "conformance mode") {
		t.Fatalf("err = %v, want conformance-persistence refusal", err)
	}
	if _, err := config.LoadStorage(env(map[string]string{
		"OAUTH2_ENVIRONMENT": "development", "OAUTH2_CONFORMANCE_MODE": "1",
	})); err != nil {
		t.Fatalf("conformance memory LoadStorage: %v", err)
	}
	if _, err := config.LoadStorage(env(map[string]string{"OAUTH2_CONFORMANCE_MODE": "yes"})); err == nil {
		t.Fatal("invalid conformance value accepted")
	}
}

func TestLoadStorageProductionRules(t *testing.T) {
	if _, err := config.LoadStorage(env(map[string]string{"OAUTH2_STORAGE_DSN": config.MemoryDSN})); err == nil {
		t.Fatal("production :memory: accepted")
	}
	if _, err := config.LoadStorage(env(map[string]string{"OAUTH2_STORAGE_DSN": "postgres://u:p@h/db"})); err == nil || !strings.Contains(err.Error(), "sslmode") {
		t.Fatalf("err = %v, want sslmode refusal", err)
	}
	if _, err := config.LoadStorage(env(map[string]string{"OAUTH2_STORAGE_DSN": "postgres://u:p@h/db?sslmode=require"})); err != nil {
		t.Fatalf("production postgres sslmode=require: %v", err)
	}
	if _, err := config.LoadStorage(env(map[string]string{
		"OAUTH2_CONFORMANCE_MODE": "1", "OAUTH2_STORAGE_DSN": "postgres://u:p@h/db?sslmode=require",
	})); err == nil {
		t.Fatal("production conformance mode accepted")
	}
}

func TestLoadStorageDoesNotLeakCredentials(t *testing.T) {
	_, err := config.LoadStorage(env(map[string]string{
		"OAUTH2_STORAGE_DSN": "postgres://alice:super-secret-password@db.example.com:5432/app",
	}))
	if err == nil || strings.Contains(err.Error(), "super-secret-password") {
		t.Fatalf("err = %v, want sslmode refusal without leaking the password", err)
	}
}
