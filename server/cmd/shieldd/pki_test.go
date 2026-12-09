package main

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func writeMasterKeyFile(t *testing.T) string {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(k)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPKIInitWritesToSecretsDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	media := filepath.Join(t.TempDir(), "root-ca.key")
	err := pkiCommand([]string{"init", "--root-export", media}, envMap(map[string]string{
		"SHIELD_ENV": "production", "SHIELD_SECRETS_DIR": dir, "SHIELD_MASTER_KEY_FILE": writeMasterKeyFile(t),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "issuing.key.enc")); err != nil {
		t.Errorf("issuing key not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "root.key.enc")); err == nil {
		t.Error("root key left on the server")
	}
	if _, err := os.Stat(media); err != nil {
		t.Errorf("root key not exported: %v", err)
	}
}

func TestPKIInitInProductionRequiresRootExport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	err := pkiCommand([]string{"init"}, envMap(map[string]string{
		"SHIELD_ENV": "production", "SHIELD_SECRETS_DIR": dir, "SHIELD_MASTER_KEY_FILE": writeMasterKeyFile(t),
	}))
	if err == nil || !strings.Contains(err.Error(), "--root-export") {
		t.Fatalf("err = %v, want mention of --root-export", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files written despite refusal: %v", entries)
	}
}

func TestDoctorWarnsAboutRootKeyOnServerButDoesNotFail(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "root.key.enc"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := doctorCommand(&out, envMap(map[string]string{"SHIELD_SECRETS_DIR": dir})); err != nil {
		t.Fatalf("doctor must warn, not fail: %v", err)
	}
	if !strings.Contains(out.String(), "WARN") || !strings.Contains(out.String(), "root") {
		t.Errorf("no root key warning: %q", out.String())
	}
	clean := t.TempDir()
	out.Reset()
	if err := doctorCommand(&out, envMap(map[string]string{"SHIELD_SECRETS_DIR": clean})); err != nil || strings.Contains(out.String(), "WARN") {
		t.Errorf("clean dir: err=%v out=%q", err, out.String())
	}
}

func TestPKIInitRefusals(t *testing.T) {
	t.Parallel()
	mk := writeMasterKeyFile(t)
	cases := map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"dev in production": {[]string{"init", "--dev"}, map[string]string{"SHIELD_ENV": "production", "SHIELD_SECRETS_DIR": t.TempDir()}, "--dev"},
		"no secrets dir":    {[]string{"init"}, map[string]string{"SHIELD_ENV": "production", "SHIELD_MASTER_KEY_FILE": mk}, "SHIELD_SECRETS_DIR"},
		"master in env":     {[]string{"init"}, map[string]string{"SHIELD_ENV": "production", "SHIELD_SECRETS_DIR": t.TempDir(), "SHIELD_MASTER_KEY": "AAAA"}, "SHIELD_MASTER_KEY_FILE"},
		"no master":         {[]string{"init"}, map[string]string{"SHIELD_ENV": "production", "SHIELD_SECRETS_DIR": t.TempDir()}, "SHIELD_MASTER_KEY_FILE"},
		"unknown":           {[]string{"export"}, map[string]string{}, "usage"},
	}
	for name, c := range cases {
		err := pkiCommand(c.args, envMap(c.env))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want mention of %q", name, err, c.want)
		}
	}
}

func TestPKIInitDevGeneratesMasterKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	err := pkiCommand([]string{"init", "--dev"}, envMap(map[string]string{"SHIELD_ENV": "dev", "SHIELD_SECRETS_DIR": dir}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "master.key")); err != nil {
		t.Errorf("dev master key missing: %v", err)
	}
}
