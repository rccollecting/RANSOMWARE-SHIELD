package domain_test

import (
	"os/exec"
	"strings"
	"testing"
)

const domainPkg = "ransomware-shield/agent/internal/domain"

// TestDomainImportsOnlyStdlib keeps the domain pure: standard library only,
// so it has no Windows-specific code and never imports the agent or server.
func TestDomainImportsOnlyStdlib(t *testing.T) {
	t.Parallel()
	out, err := exec.Command("go", "list", "-deps", "-f",
		"{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if pkg == domainPkg {
			continue
		}
		t.Errorf("domain depends on non-stdlib package %s", pkg)
	}
}
