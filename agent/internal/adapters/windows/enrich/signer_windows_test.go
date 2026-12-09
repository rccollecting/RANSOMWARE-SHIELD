//go:build windows

package enrich_test

import (
	"os"
	"path/filepath"
	"testing"

	"ransomware-shield/agent/internal/adapters/windows/enrich"
)

// Read-only checks, no elevation needed.
func TestSignerOfSystemBinary(t *testing.T) {
	p := filepath.Join(os.Getenv("SystemRoot"), "System32", "notepad.exe")
	name, err := enrich.SignerOf(p)
	if err != nil || name != "Microsoft Windows" {
		t.Fatalf("got %q %v", name, err)
	}
	h, err := enrich.SHA256File(p, enrich.MaxHashSize)
	if err != nil || len(h) != 64 {
		t.Fatalf("hash %q %v", h, err)
	}
}

func TestSignerOfUnsignedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "plain.exe")
	if err := os.WriteFile(p, []byte("MZ not signed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if name, err := enrich.SignerOf(p); err == nil || name != "" {
		t.Fatalf("unsigned file must fail verification, got %q %v", name, err)
	}
}

func TestLiveImagesIncludesSelf(t *testing.T) {
	self, _ := os.Executable()
	imgs, err := enrich.LiveImages()
	if err != nil || len(imgs) == 0 {
		t.Fatalf("%v %d", err, len(imgs))
	}
	found := false
	for _, i := range imgs {
		if filepath.Clean(i) == filepath.Clean(self) {
			found = true
		}
	}
	if !found {
		t.Fatal("test binary not listed among live images")
	}
}
