package domain_test

import (
	"os/exec"
	"strings"
	"testing"
)

const domainPkg = "ransomware-shield/agent/internal/domain"

// allowedNonStdlib is the only code the domain may import besides the
// standard library: the guardrail limits shared with the server, which are
// themselves stdlib-only (their own architecture test enforces that).
var allowedNonStdlib = map[string]bool{
	domainPkg: true,
	"ransomware-shield/contracts/policyguard": true,
}

// TestDomainImportsOnlyStdlib keeps the domain pure: standard library and
// contracts/policyguard only, so it has no Windows-specific code and never
// imports the agent adapters, generated code or server.
func TestDomainImportsOnlyStdlib(t *testing.T) {
	t.Parallel()
	out, err := exec.Command("go", "list", "-deps", "-f",
		"{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if allowedNonStdlib[pkg] {
			continue
		}
		t.Errorf("domain depends on non-stdlib package %s", pkg)
	}
}
