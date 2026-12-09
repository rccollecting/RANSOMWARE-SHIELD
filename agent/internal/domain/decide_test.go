package domain

import (
	"reflect"
	"strings"
	"testing"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

func kinds(as []shieldv1.Action) []shieldv1.ActionKind {
	out := []shieldv1.ActionKind{}
	for _, a := range as {
		out = append(out, a.Kind)
	}
	return out
}

// Matriz nivel × protegido × modo × auto_enabled × kill switch (§4.4).
// En E1 TODO sale con would_have=true y el modo efectivo es sombra.
func TestDecideMatrix(t *testing.T) {
	const pid = 4242
	img := `C:\Users\u\AppData\Local\Temp\evil.exe`
	want := map[shieldv1.Level]map[bool][]shieldv1.ActionKind{
		shieldv1.LevelNone:   {false: {}, true: {}},
		shieldv1.LevelMedium: {false: {}, true: {}},
		shieldv1.LevelHigh: {
			false: {shieldv1.ActionRequestApproval},
			true:  {shieldv1.ActionRequestApproval},
		},
		shieldv1.LevelCritical: {
			false: {shieldv1.ActionKillProcess, shieldv1.ActionCutSMB, shieldv1.ActionIsolateFull},
			true:  {shieldv1.ActionKillProcess, shieldv1.ActionCutSMB, shieldv1.ActionRequestApproval},
		},
	}
	for level, byProt := range want {
		for protected, wantKinds := range byProt {
			for _, mode := range []shieldv1.Mode{shieldv1.ModeShadow, shieldv1.ModeEnforce} {
				for _, auto := range []bool{false, true} {
					for _, ks := range []bool{false, true} {
						p := shieldv1.DefaultPolicy()
						p.Mode, p.Response.AutoEnabled = mode, auto
						a := Assessment{Level: level, PrevLevel: shieldv1.LevelNone, Changed: level != shieldv1.LevelNone,
							Score: 95, AttributedPID: pid, AttributedImage: img}
						got := Decide(a, p, HostProfile{AgentID: "a1", Protected: protected}, KillSwitch{Active: ks})
						if !reflect.DeepEqual(kinds(got), wantKinds) {
							t.Errorf("%s protegido=%v %s auto=%v ks=%v: %v, esperaba %v", level, protected, mode, auto, ks, kinds(got), wantKinds)
						}
						for _, act := range got {
							if !act.WouldHave {
								t.Errorf("E1: acción ejecutable %+v (%s %s auto=%v ks=%v)", act, level, mode, auto, ks)
							}
							if !strings.HasPrefix(act.Reason, "habría") {
								t.Errorf("la razón debe decir \"habría ...\": %q", act.Reason)
							}
							if protected && act.Kind == shieldv1.ActionIsolateFull {
								t.Error("un host protegido nunca recibe isolate_full automático")
							}
						}
						if m := EffectiveMode(p, KillSwitch{Active: ks}); m != shieldv1.ModeShadow {
							t.Errorf("E1: modo efectivo %s", m)
						}
					}
				}
			}
		}
	}
}

func TestDecideOnlyWhenLevelRises(t *testing.T) {
	p := shieldv1.DefaultPolicy()
	down := Assessment{Level: shieldv1.LevelHigh, PrevLevel: shieldv1.LevelCritical, Changed: true, AttributedPID: 50}
	if got := Decide(down, p, HostProfile{}, KillSwitch{}); len(got) != 0 {
		t.Fatalf("bajar no acciona: %+v", got)
	}
	same := Assessment{Level: shieldv1.LevelCritical, PrevLevel: shieldv1.LevelCritical, Changed: false, AttributedPID: 50}
	if got := Decide(same, p, HostProfile{}, KillSwitch{}); len(got) != 0 {
		t.Fatalf("sin cambio no acciona: %+v", got)
	}
	up := Assessment{Level: shieldv1.LevelCritical, PrevLevel: shieldv1.LevelHigh, Changed: true, AttributedPID: 50}
	if got := Decide(up, p, HostProfile{}, KillSwitch{}); len(got) != 3 {
		t.Fatalf("High->Critical debe dar 3 acciones: %+v", got)
	}
}

func TestNeverKillCriticalOrUnattributed(t *testing.T) {
	p := shieldv1.DefaultPolicy()
	cases := []struct {
		pid  uint32
		img  string
		kill bool
	}{
		{0, "", false}, // sin atribución
		{4, "System", false},
		{612, `C:\Windows\System32\lsass.exe`, false},
		{700, `C:\WINDOWS\system32\csrss.exe`, false},
		{800, `C:\Windows\System32\winlogon.exe`, false},
		{900, `C:\Users\u\Desktop\lsass.exe`, true}, // impostor fuera de System32
		{1000, `C:\Temp\evil.exe`, true},
	}
	for _, c := range cases {
		a := Assessment{Level: shieldv1.LevelCritical, PrevLevel: shieldv1.LevelNone, Changed: true, AttributedPID: c.pid, AttributedImage: c.img}
		got := kinds(Decide(a, p, HostProfile{}, KillSwitch{}))
		hasKill := len(got) > 0 && got[0] == shieldv1.ActionKillProcess
		if hasKill != c.kill {
			t.Errorf("pid %d %q: kill=%v, esperaba %v (%v)", c.pid, c.img, hasKill, c.kill, got)
		}
	}
}

// risk-scoring "Critical en sombra": se registra "habría aislado" con
// score, señales y hora.
func TestBuildDecisionShadow(t *testing.T) {
	p := shieldv1.DefaultPolicy()
	p.Version = 7
	e := NewEngine(p, "a1")
	a := e.Observe(shieldv1.Signal{TS: t0, Type: shieldv1.SigCanaryModified, PID: 321, Image: `C:\x\ransim.exe`}, t0)
	d := BuildDecision("d1", a, p, ProfileFor(p, "a1"), KillSwitch{})
	if d.Mode != shieldv1.ModeShadow || d.Level != shieldv1.LevelCritical || d.Score != 100 || d.PolicyVersion != 7 {
		t.Fatalf("decisión: %+v", d)
	}
	if !d.TS.Equal(t0) || len(d.Contributors) != 1 || d.Contributors[0].Type != shieldv1.SigCanaryModified {
		t.Fatalf("faltan hora o señales: %+v", d)
	}
	var isolate bool
	for _, act := range d.Actions {
		if act.Kind == shieldv1.ActionIsolateFull && act.WouldHave && strings.Contains(act.Reason, "habría hecho") {
			isolate = true
		}
	}
	if !isolate {
		t.Fatalf("falta \"habría aislado\": %+v", d.Actions)
	}
	empty := BuildDecision("d2", Assessment{Level: shieldv1.LevelNone, PrevLevel: shieldv1.LevelMedium, Changed: true}, p, HostProfile{}, KillSwitch{})
	if empty.Actions == nil || empty.Contributors == nil {
		t.Fatal("actions y contributors deben ser listas (no null en JSON)")
	}
}
