package domain_test

import (
	"testing"

	"ransomware-shield/agent/internal/domain"
)

func TestEmptyHashNeverMatchesHashRule(t *testing.T) {
	al := domain.Allowlist{{SHA256: "ab12"}}
	for _, p := range []domain.Process{
		{Path: `C:\big.exe`},
		{Path: `C:\big.exe`, Unhashed: true, UnhashedReason: "too_large"},
	} {
		if al.Allows(p) {
			t.Fatalf("%+v must not match a hash rule", p)
		}
	}
	if (domain.Allowlist{{}}).Allows(domain.Process{}) {
		t.Fatal("empty entry matched empty process")
	}
}
