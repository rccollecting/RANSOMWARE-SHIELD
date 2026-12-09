package domain

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const modulePrefix = "github.com/rccollecting/ransomware-shield/"

// allowedDomainDeps son los únicos paquetes no-stdlib que puede importar el
// dominio (design §3; tasks 1.5b.4).
var allowedDomainDeps = map[string]bool{
	modulePrefix + "contracts/gen/go/shieldv1": true,
	modulePrefix + "contracts/policyguard":     true,
}

func goTool(t *testing.T) string {
	t.Helper()
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	exe := "go"
	if runtime.GOOS == "windows" {
		exe = "go.exe"
	}
	if root := os.Getenv("GOROOT"); root != "" {
		return filepath.Join(root, "bin", exe)
	}
	t.Skip("no se encontró el comando go para el test de arquitectura")
	return ""
}

func goList(t *testing.T, goos string, args ...string) []string {
	t.Helper()
	cmd := exec.Command(goTool(t), append([]string{"list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}"}, args...)...)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("go list %v: %v\n%s", args, err, ee.Stderr)
		}
		t.Fatalf("go list %v: %v", args, err)
	}
	var deps []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			deps = append(deps, l)
		}
	}
	return deps
}

// El dominio es puro: solo stdlib + contratos. Nada de adaptadores,
// golang.org/x/sys/windows, bbolt ni red propia. Se mira con GOOS=windows
// y linux para que un archivo con build tag no se cuele.
func TestDomainIsPure(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		for _, dep := range goList(t, goos, ".") {
			if dep == modulePrefix+"agent/internal/domain" {
				continue
			}
			if !allowedDomainDeps[dep] {
				t.Errorf("GOOS=%s: internal/domain importa %s (solo stdlib, shieldv1 y policyguard)", goos, dep)
			}
		}
	}
}

// El agente no importa el servidor ni el simulador ransim (§18.8), y nada
// fuera de adapters importa golang.org/x/sys/windows.
func TestAgentModuleBoundaries(t *testing.T) {
	deps := goList(t, "windows", "../../...")
	for _, d := range deps {
		if strings.HasPrefix(d, modulePrefix+"server") {
			t.Errorf("el agente depende del servidor: %s", d)
		}
		if strings.Contains(d, "ransim") {
			t.Errorf("el agente depende de ransim: %s", d)
		}
	}
	for _, pkg := range []string{"../app", "../ports"} {
		for _, d := range goList(t, "windows", pkg) {
			if strings.HasPrefix(d, "golang.org/x/sys/windows") || strings.Contains(d, "/internal/adapters/windows") {
				t.Errorf("%s importa %s: lo específico de Windows va en adapters", pkg, d)
			}
		}
	}
}
