package app

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/contracts/policyguard"
)

// Gate de calibración (tasks 1.7): con la política por defecto ninguna traza
// benigna llega a Critical y todas las maliciosas sí. Las trazas son
// sintéticas (agent/testdata/traces); la calibración real sale del piloto.
func TestReplayGate(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "traces", "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	if len(files) == 0 {
		t.Fatal("no hay trazas en testdata/traces")
	}
	required := map[string]bool{"backup": false, "windows-update": false, "compilation": false,
		"7zip-extraction": false, "onedrive-sync": false}
	malicious := 0
	for _, f := range files {
		tr, err := LoadTrace(f)
		if err != nil {
			t.Fatal(err)
		}
		p := shieldv1.DefaultPolicy()
		// La allowlist de la traza tiene que ser una que el servidor aceptaría.
		withAllow := p
		withAllow.Allowlist = append(withAllow.Allowlist, tr.Meta.Allowlist...)
		if v := policyguard.Validate(withAllow); len(v) > 0 {
			t.Fatalf("%s: la allowlist de la traza viola guardrails: %+v", tr.Meta.Name, v)
		}
		res := Replay(tr, p, t0)
		t.Logf("%-22s %-9s max=%3d nivel=%-8s critical_a=%v decisiones=%d", tr.Meta.Name, tr.Meta.Expect,
			res.MaxScore, res.MaxLevel, res.FirstCriticalAt, len(res.Decisions))
		for _, d := range res.Decisions {
			if d.Mode != shieldv1.ModeShadow {
				t.Errorf("%s: decisión fuera de sombra", tr.Meta.Name)
			}
			for _, a := range d.Actions {
				if !a.WouldHave || !strings.HasPrefix(a.Reason, "habría") {
					t.Errorf("%s: acción ejecutable %+v", tr.Meta.Name, a)
				}
			}
		}
		switch tr.Meta.Expect {
		case "benign":
			if _, ok := required[tr.Meta.Name]; ok {
				required[tr.Meta.Name] = true
			}
			if res.MaxLevel == shieldv1.LevelCritical {
				t.Errorf("FALSO POSITIVO: la traza benigna %s llegó a Critical (max %d)", tr.Meta.Name, res.MaxScore)
			}
		case "malicious":
			malicious++
			if res.MaxLevel != shieldv1.LevelCritical || res.FirstCriticalAt < 0 {
				t.Errorf("FALSO NEGATIVO: la traza maliciosa %s no llegó a Critical (max %d)", tr.Meta.Name, res.MaxScore)
			}
		}
	}
	for name, seen := range required {
		if !seen {
			t.Errorf("falta la traza benigna %s", name)
		}
	}
	if malicious == 0 {
		t.Error("falta al menos una traza maliciosa")
	}
}

func TestReadTraceRejectsGarbage(t *testing.T) {
	for _, in := range []string{
		`{"at":"1s","type":"mass_file_modification"}`, // sin meta
		"{\"meta\":{\"expect\":\"benign\"}}\n{\"at\":\"1s\",\"type\":\"update_now\"}",
		"{\"meta\":{\"expect\":\"benign\"}}\n{\"at\":\"-1s\",\"type\":\"mass_file_modification\"}",
		"{\"meta\":{\"expect\":\"benign\"}}\n{\"at\":\"1s\",\"type\":\"mass_file_modification\",\"extra\":1}",
		"{\"meta\":{\"expect\":\"quizas\"}}",
	} {
		if _, err := ReadTrace(strings.NewReader(in)); err == nil {
			t.Errorf("debía rechazar %q", in)
		}
	}
}
