package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadMissingPostgresPasswordNamesVariable(t *testing.T) {
	t.Parallel()
	_, err := Load(env(map[string]string{}))
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"POSTGRES_PASSWORD", "POSTGRES_PASSWORD_FILE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()
	cfg, err := Load(env(map[string]string{"POSTGRES_PASSWORD_FILE": writeSecret(t, "pw", "pw", 0o400)}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Env != "production" {
		t.Errorf("env default = %q, want production", cfg.Env)
	}
	if cfg.DB.Host != "postgres" || cfg.DB.Port != "5432" || cfg.DB.Name != "shield" {
		t.Errorf("unexpected db defaults: %+v", cfg.DB)
	}
	if cfg.ListenAddr != ":8080" {
		t.Errorf("listen default = %q", cfg.ListenAddr)
	}
}

func TestLoadPasswordFromFile(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(p, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(env(map[string]string{"POSTGRES_PASSWORD_FILE": p}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DB.OwnerPassword != "from-file" {
		t.Errorf("password = %q", cfg.DB.OwnerPassword)
	}
}

func TestLoadRejectsUnknownEnv(t *testing.T) {
	t.Parallel()
	_, err := Load(env(map[string]string{"POSTGRES_PASSWORD": "x", "SHIELD_ENV": "staging"}))
	if err == nil || !strings.Contains(err.Error(), "SHIELD_ENV") {
		t.Fatalf("expected SHIELD_ENV error, got %v", err)
	}
}
