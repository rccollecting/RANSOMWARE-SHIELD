package enrich_test

import (
	"os"
	"path/filepath"
	"testing"

	"ransomware-shield/agent/internal/adapters/windows/enrich"
)

func TestSHA256File(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(p, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := enrich.SHA256File(p, 1<<20)
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if err != nil || got != want {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestSHA256FileSkipsLargeFiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(p, make([]byte, 100), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := enrich.SHA256File(p, 10)
	if err != nil || got != "" {
		t.Fatalf("got %q %v, want empty hash for oversize file", got, err)
	}
}
