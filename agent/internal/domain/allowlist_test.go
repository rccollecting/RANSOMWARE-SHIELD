package domain_test

import (
	"testing"

	"ransomware-shield/agent/internal/domain"
)

const (
	shaA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestAllowlistAllows(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		list domain.Allowlist
		proc domain.Process
		want bool
	}{
		{"sha match any path", domain.Allowlist{{SHA256: shaA}},
			domain.Process{SHA256: shaA, Path: `C:\anywhere\x.exe`}, true},
		{"sha match is case-insensitive", domain.Allowlist{{SHA256: "ABCD" + shaA[4:]}},
			domain.Process{SHA256: "abcd" + shaA[4:]}, true},
		{"sha mismatch", domain.Allowlist{{SHA256: shaA}},
			domain.Process{SHA256: shaB}, false},
		{"signer plus path", domain.Allowlist{{Signer: "Acme", Path: `C:\Program Files\Acme\b.exe`}},
			domain.Process{Signer: "Acme", Path: `c:/program files/acme/b.exe`}, true},
		{"signer right path wrong", domain.Allowlist{{Signer: "Acme", Path: `C:\Program Files\Acme\b.exe`}},
			domain.Process{Signer: "Acme", Path: `C:\Users\bob\b.exe`}, false},
		{"signer wrong path right", domain.Allowlist{{Signer: "Acme", Path: `C:\Program Files\Acme\b.exe`}},
			domain.Process{Signer: "Evil", Path: `C:\Program Files\Acme\b.exe`}, false},
		{"unsigned process never matches signer entry", domain.Allowlist{{Signer: "Acme", Path: `C:\a.exe`}},
			domain.Process{Path: `C:\a.exe`}, false},
		{"path alone is rejected", domain.Allowlist{{Path: `C:\Program Files\Acme\b.exe`}},
			domain.Process{Path: `C:\Program Files\Acme\b.exe`}, false},
		{"signer without path is rejected", domain.Allowlist{{Signer: "Acme"}},
			domain.Process{Signer: "Acme", Path: `C:\a.exe`}, false},
		{"empty entry matches nothing", domain.Allowlist{{}},
			domain.Process{}, false},
		{"wildcard hash matches nothing", domain.Allowlist{{SHA256: "*"}},
			domain.Process{SHA256: shaA}, false},
		{"wildcard signer matches nothing", domain.Allowlist{{Signer: "*", Path: `C:\a.exe`}},
			domain.Process{Signer: "Acme", Path: `C:\a.exe`}, false},
		{"empty list", nil, domain.Process{SHA256: shaA}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.list.Allows(tc.proc); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAllowedProcessGivesZeroScoreEndToEnd(t *testing.T) {
	t.Parallel()
	list := domain.Allowlist{{SHA256: shaA}}
	e := domain.NewEngine(domain.DefaultConfig())
	s := domain.Signal{Type: domain.CanaryModified, At: t0, PID: 5,
		Allowed: list.Allows(domain.Process{SHA256: shaA})}
	if a := e.Observe(s, t0); a.Score != 0 {
		t.Fatalf("allowlisted backup agent scored %d", a.Score)
	}
}
