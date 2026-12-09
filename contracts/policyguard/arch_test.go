package policyguard_test

import (
	"os/exec"
	"strings"
	"testing"
)

// TestOnlyStdlib enforces the design rule: policyguard imports nothing but
// the standard library, so the agent can embed it with zero supply chain.
func TestOnlyStdlib(t *testing.T) {
	t.Parallel()
	out, err := exec.Command("go", "list", "-deps", "-f",
		"{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, pkg := range strings.Fields(string(out)) {
		if pkg != "ransomware-shield/contracts/policyguard" {
			t.Errorf("non-stdlib dependency: %s", pkg)
		}
	}
}
