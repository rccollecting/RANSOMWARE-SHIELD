package pki

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ransomware-shield/server/internal/keyring"
)

func TestInitWritesSealedMaterialWith0600(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mk := masterKey(t)
	if err := Init(dir, mk, InitOptions{Env: "production", Now: t0}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{FileRootCert, FileRootKey, FileIssuingCert, FileIssuingKey} {
		st, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v, want 0600", name, st.Mode().Perm())
		}
	}
	keyFile, _ := os.ReadFile(filepath.Join(dir, FileIssuingKey))
	if strings.Contains(string(keyFile), "PRIVATE KEY") {
		t.Error("issuing key is stored in the clear")
	}

	issuing, root, err := LoadIssuing(dir, mk)
	if err != nil {
		t.Fatal(err)
	}
	der, err := issuing.IssueAgentCert("t-1", "a-1", agentKey(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewVerifier(root, issuing.Cert, nil).Verify(der, t0.Add(time.Hour)); err != nil {
		t.Fatalf("cert from reloaded CA does not verify: %v", err)
	}
	if _, _, err := LoadIssuing(dir, masterKey(t)); err == nil {
		t.Error("issuing CA loaded with the wrong master key")
	}
}

func TestInitRefusesToOverwriteExistingMaterial(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mk := masterKey(t)
	if err := Init(dir, mk, InitOptions{Env: "production", Now: t0}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, FileIssuingKey))
	if err := Init(dir, mk, InitOptions{Env: "production", Now: t0}); err == nil {
		t.Fatal("second init overwrote existing PKI")
	}
	after, _ := os.ReadFile(filepath.Join(dir, FileIssuingKey))
	if string(before) != string(after) {
		t.Error("existing key changed")
	}

	// A single stray file is enough to refuse, and nothing else is written.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, FileRootCert), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Init(dir2, mk, InitOptions{Env: "production", Now: t0}); err == nil {
		t.Fatal("init ran over a partial PKI")
	}
	if _, err := os.Stat(filepath.Join(dir2, FileIssuingKey)); err == nil {
		t.Error("init wrote files despite refusing")
	}
}

func TestDevModeRefusedInProduction(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := Init(dir, nil, InitOptions{Env: "production", Dev: true, Now: t0}); err == nil {
		t.Fatal("--dev accepted with SHIELD_ENV=production")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("files written despite refusal: %v", entries)
	}
}

func TestDevModeGeneratesMasterKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := Init(dir, nil, InitOptions{Env: "dev", Dev: true, Now: t0}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, FileDevMasterKey))
	if err != nil {
		t.Fatal(err)
	}
	v, key, err := keyring.ParseKey(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("dev master key invalid: %v", err)
	}
	mk, _ := keyring.New(v, map[int][]byte{v: key})
	if _, _, err := LoadIssuing(dir, mk); err != nil {
		t.Fatalf("dev PKI not loadable with its master key: %v", err)
	}
}

func TestInitWithoutMasterKeyOutsideDevFails(t *testing.T) {
	t.Parallel()
	if err := Init(t.TempDir(), nil, InitOptions{Env: "production", Now: t0}); err == nil {
		t.Fatal("init without master key accepted")
	}
}

func TestInitExportsRootKeyOutsideSecretsDirAndDoesNotKeepIt(t *testing.T) {
	t.Parallel()
	dir, media := t.TempDir(), filepath.Join(t.TempDir(), "root-ca.key")
	if err := Init(dir, masterKey(t), InitOptions{Env: "production", Now: t0, RootExportPath: media}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileRootKey)); err == nil {
		t.Error("root key still on the server")
	}
	if RootKeyInDir(dir) {
		t.Error("RootKeyInDir reports a root key after export")
	}
	pemKey, err := os.ReadFile(media)
	if err != nil || !strings.Contains(string(pemKey), "EC PRIVATE KEY") {
		t.Fatalf("exported root key unreadable: %v", err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(media); st.Mode().Perm() != 0o600 {
			t.Errorf("export mode = %v, want 0600", st.Mode().Perm())
		}
	}
}

func TestInitRefusesExportInsideSecretsDirOrOverExistingFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := Init(dir, masterKey(t), InitOptions{Env: "production", Now: t0, RootExportPath: filepath.Join(dir, "sub", "root.key")}); err == nil {
		t.Fatal("export inside the secrets dir accepted")
	}
	existing := filepath.Join(t.TempDir(), "root.key")
	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Init(t.TempDir(), masterKey(t), InitOptions{Env: "production", Now: t0, RootExportPath: existing}); err == nil {
		t.Fatal("export over an existing file accepted")
	}
}

func TestRootKeyInDirDetectsALeftoverRootKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := Init(dir, masterKey(t), InitOptions{Env: "production", Now: t0}); err != nil {
		t.Fatal(err)
	}
	if !RootKeyInDir(dir) {
		t.Error("a root key on the server must be reported")
	}
}
