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
	err := pkiCommand([]string{"init"}, envMap(map[string]string{
		"SHIELD_ENV": "production", "SHIELD_SECRETS_DIR": dir, "SHIELD_MASTER_KEY_FILE": writeMasterKeyFile(t),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "issuing.key.enc")); err != nil {
		t.Errorf("issuing key not written: %v", err)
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
