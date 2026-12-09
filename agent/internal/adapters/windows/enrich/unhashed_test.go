package enrich_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/enrich"
	"ransomware-shield/agent/internal/domain"
)

func TestSHA256FileTooLargeIsExplicit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(p, make([]byte, 100), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := enrich.SHA256File(p, 10); !errors.Is(err, enrich.ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestOversizeImageIsMarkedUnhashed(t *testing.T) {
	r := enrich.Resolver{
		Stat:   func(string) (int64, time.Time, error) { return 1, time.Unix(1, 0), nil },
		Hash:   func(string) (string, error) { return "", enrich.ErrTooLarge },
		Signer: func(string) (string, error) { return "Acme", nil },
	}
	al := func() domain.Allowlist { return domain.Allowlist{{SHA256: "ab12"}} }
	e := enrich.New(r, al, 0, 8)
	p, err := e.Identify(context.Background(), img)
	if err != nil || !p.Unhashed || p.UnhashedReason != "too_large" || p.SHA256 != "" || p.Signer != "Acme" {
		t.Fatalf("got %+v %v", p, err)
	}
	out, _ := e.Enrich(context.Background(), domain.Signal{Image: img})
	if out.Allowed {
		t.Fatal("unhashed image must not match a hash rule")
	}
}
