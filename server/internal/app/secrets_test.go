package app

import (
	"bytes"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeSecret(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func quietLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

func TestProductionRejectsMasterKeyInEnvironment(t *testing.T) {
	t.Parallel()
	log, _ := quietLogger()
	_, err := LoadWith(env(map[string]string{
		"SHIELD_ENV":        "production",
		"POSTGRES_PASSWORD": "x",
		"SHIELD_MASTER_KEY": "c2VjcmV0",
	}), log)
	if err == nil {
		t.Fatal("expected refusal")
	}
	if !strings.Contains(err.Error(), "SHIELD_MASTER_KEY_FILE") {
		t.Errorf("error %q must tell to use SHIELD_MASTER_KEY_FILE", err)
	}
	if strings.Contains(err.Error(), "c2VjcmV0") {
		t.Errorf("error leaks the secret value")
	}
}

func TestProductionAcceptsValidSecretFiles(t *testing.T) {
	t.Parallel()
	log, _ := quietLogger()
	pw := writeSecret(t, "pg", "pg-secret\n", 0o400)
	mk := writeSecret(t, "mk", "bWFzdGVy\n", 0o600)
	cfg, err := LoadWith(env(map[string]string{
		"SHIELD_ENV":             "production",
		"POSTGRES_PASSWORD_FILE": pw,
		"SHIELD_MASTER_KEY_FILE": mk,
	}), log)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DB.OwnerPassword != "pg-secret" {
		t.Errorf("trailing newline not trimmed: %q", cfg.DB.OwnerPassword)
	}
	if cfg.MasterKey != "bWFzdGVy" {
		t.Errorf("master key = %q", cfg.MasterKey)
	}
}

func TestProductionRejectsWorldReadableSecretFile(t *testing.T) {
	t.Parallel()
	if !permissionChecksSupported {
		t.Skip("permission checks are not enforced on this OS")
	}
	log, _ := quietLogger()
	pw := writeSecret(t, "pg", "pg-secret", 0o644)
	_, err := LoadWith(env(map[string]string{
		"SHIELD_ENV":             "production",
		"POSTGRES_PASSWORD_FILE": pw,
	}), log)
	if err == nil || !strings.Contains(err.Error(), pw) {
		t.Fatalf("expected error naming %s, got %v", pw, err)
	}
}

func TestProductionRejectsWritableSecretsDir(t *testing.T) {
	t.Parallel()
	if !permissionChecksSupported {
		t.Skip("permission checks are not enforced on this OS")
	}
	log, _ := quietLogger()
	pw := writeSecret(t, "pg", "pg-secret", 0o400)
	if err := os.Chmod(filepath.Dir(pw), 0o777); err != nil { // #nosec G302 -- deliberately insecure for the test
		t.Fatal(err)
	}
	_, err := LoadWith(env(map[string]string{
		"SHIELD_ENV":             "production",
		"POSTGRES_PASSWORD_FILE": pw,
	}), log)
	if err == nil || !strings.Contains(err.Error(), filepath.Dir(pw)) {
		t.Fatalf("expected error naming the directory, got %v", err)
	}
}

func TestDevAllowsEnvironmentSecretsWithWarning(t *testing.T) {
	t.Parallel()
	log, buf := quietLogger()
	cfg, err := LoadWith(env(map[string]string{
		"SHIELD_ENV":        "dev",
		"POSTGRES_PASSWORD": "dev-pw-value",
		"SHIELD_MASTER_KEY": "dev-master-value",
	}), log)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MasterKey != "dev-master-value" {
		t.Errorf("master key not loaded in dev")
	}
	if !strings.Contains(buf.String(), "SHIELD_MASTER_KEY") {
		t.Errorf("expected a warning naming SHIELD_MASTER_KEY, got %q", buf.String())
	}
	for _, v := range []string{"dev-pw-value", "dev-master-value"} {
		if strings.Contains(buf.String(), v) {
			t.Errorf("log leaks secret value %q", v)
		}
	}
}

func TestMissingSecretFileNamesVariableAndFile(t *testing.T) {
	t.Parallel()
	log, _ := quietLogger()
	missing := filepath.Join(t.TempDir(), "nope")
	_, err := LoadWith(env(map[string]string{
		"SHIELD_ENV":             "dev",
		"POSTGRES_PASSWORD_FILE": missing,
	}), log)
	if err == nil || !strings.Contains(err.Error(), "POSTGRES_PASSWORD_FILE") || !strings.Contains(err.Error(), missing) {
		t.Fatalf("error must name variable and file, got %v", err)
	}
}

func TestReadyzDoesNotExposeSecrets(t *testing.T) {
	t.Parallel()
	const secret = "super-secret-value"
	h := NewHandler(fakePinger{err: errString("dial postgres://u:" + secret + "@h/db failed")})
	rec := get(h, "/readyz")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), secret) {
		t.Errorf("readyz body leaks secret")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
