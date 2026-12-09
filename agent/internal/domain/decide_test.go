package domain_test

import (
	"slices"
	"strings"
	"testing"

	"ransomware-shield/agent/internal/domain"
)

func up(level domain.Level, pid uint32, image string) domain.Assessment {
	return domain.Assessment{Level: level, Previous: domain.LevelLow, Changed: true, PID: pid, Image: image}
}

func kinds(as []domain.Action) []domain.ActionKind {
	out := make([]domain.ActionKind, 0, len(as))
	for _, a := range as {
		out = append(out, a.Kind)
	}
	return out
}

func enforce() domain.Policy { return domain.Policy{Mode: domain.ModeEnforce, AutoEnabled: true} }

func TestDefaultsAreShadowAndAutoOff(t *testing.T) {
	t.Parallel()
	for name, p := range map[string]domain.Policy{"default": domain.DefaultPolicy(), "zero": {}} {
		if p.Mode != domain.ModeShadow || p.AutoEnabled {
			t.Errorf("%s policy must be shadow with auto off: %+v", name, p)
		}
	}
}

func TestDecideEnforceNormalHost(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		a     domain.Assessment
		wants []domain.ActionKind
	}{
		{"low", up(domain.LevelLow, 10, "x.exe"), nil},
		{"medium acts on nothing", up(domain.LevelMedium, 10, "x.exe"), nil},
		{"high asks for approval, no network action", up(domain.LevelHigh, 10, "x.exe"),
			[]domain.ActionKind{domain.ActionOpenIncident, domain.ActionRequestApproval}},
		{"critical kills then cuts SMB then isolates", up(domain.LevelCritical, 10, "x.exe"),
			[]domain.ActionKind{domain.ActionOpenIncident, domain.ActionKillTree, domain.ActionCutSMB, domain.ActionIsolateFull}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := kinds(domain.Decide(tc.a, enforce(), domain.HostProfile{}, domain.KillSwitch{}))
			if !slices.Equal(got, tc.wants) {
				t.Fatalf("got %v, want %v", got, tc.wants)
			}
		})
	}
}

func TestDecideKillTargetsAttributedPID(t *testing.T) {
	t.Parallel()
	as := domain.Decide(up(domain.LevelCritical, 4242, "x.exe"), enforce(), domain.HostProfile{}, domain.KillSwitch{})
	for _, a := range as {
		if a.Kind == domain.ActionKillTree && a.PID != 4242 {
			t.Fatalf("kill targeted pid %d", a.PID)
		}
	}
}

func TestDecideProtectedHostNeverAutoIsolates(t *testing.T) {
	t.Parallel()
	as := domain.Decide(up(domain.LevelCritical, 10, "x.exe"), enforce(), domain.HostProfile{Protected: true}, domain.KillSwitch{})
	want := []domain.ActionKind{domain.ActionOpenIncident, domain.ActionKillTree, domain.ActionCutSMB, domain.ActionRequestApproval}
	if got := kinds(as); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	last := as[len(as)-1]
	if last.Detail != "isolate_full" {
		t.Fatalf("approval must be for isolate_full, got %q", last.Detail)
	}
}

func TestDecideNoKillWithoutSafeTarget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		pid   uint32
		image string
	}{
		{"no attribution", 0, ""},
		{"System pid 4 (remote SMB actor)", 4, "System"},
		{"lsass", 700, `C:\Windows\System32\lsass.exe`},
		{"csrss upper case", 701, "CSRSS.EXE"},
		{"smss", 702, "smss.exe"},
		{"wininit", 703, "wininit.exe"},
		{"services", 704, "services.exe"},
		{"winlogon", 705, "winlogon.exe"},
		{"system by name", 706, "System"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			as := domain.Decide(up(domain.LevelCritical, tc.pid, tc.image), enforce(), domain.HostProfile{}, domain.KillSwitch{})
			if slices.Contains(kinds(as), domain.ActionKillTree) {
				t.Fatalf("must not kill %q (%d): %v", tc.image, tc.pid, kinds(as))
			}
			if !slices.Contains(kinds(as), domain.ActionCutSMB) {
				t.Fatalf("network containment must still happen: %v", kinds(as))
			}
		})
	}
}

// Matrix: level x protected x mode x auto x kill switch (design 4.4).
func TestDecideMatrixInvariants(t *testing.T) {
	t.Parallel()
	levels := []domain.Level{domain.LevelLow, domain.LevelMedium, domain.LevelHigh, domain.LevelCritical}
	bools := []bool{false, true}
	modes := []domain.Mode{domain.ModeShadow, domain.ModeEnforce}
	for _, lvl := range levels {
		for _, prot := range bools {
			for _, mode := range modes {
				for _, auto := range bools {
					for _, ks := range bools {
						p := domain.Policy{Mode: mode, AutoEnabled: auto}
						h := domain.HostProfile{Protected: prot}
						as := domain.Decide(up(lvl, 10, "x.exe"), p, h, domain.KillSwitch{Active: ks})
						responding := mode == domain.ModeEnforce && auto && !ks
						for _, a := range as {
							if prot && a.Kind == domain.ActionIsolateFull {
								t.Errorf("protected host auto-isolated (%v %v %v %v)", lvl, mode, auto, ks)
							}
							if !responding && a.Executable() {
								t.Errorf("non-responding context returned executable %v (%v %v %v %v)", a.Kind, lvl, prot, mode, auto)
							}
							if (mode == domain.ModeShadow || ks) && a.Kind == domain.ActionRequestApproval {
								t.Errorf("non-responding context requested approval (%v)", lvl)
							}
						}
						if lvl >= domain.LevelHigh && !slices.Contains(kinds(as), domain.ActionOpenIncident) {
							t.Errorf("incident must be created at %v even in shadow", lvl)
						}
						if lvl < domain.LevelHigh && len(as) != 0 {
							t.Errorf("%v must not act: %v", lvl, kinds(as))
						}
					}
				}
			}
		}
	}
}

func TestDecideShadowReportsWouldHaveDone(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		p    domain.Policy
		ks   bool
	}{
		{"shadow", domain.DefaultPolicy(), false},
		{"enforce but kill switch", enforce(), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			crit := domain.Decide(up(domain.LevelCritical, 4242, "x.exe"), tc.p, domain.HostProfile{}, domain.KillSwitch{Active: tc.ks})
			var note string
			for _, a := range crit {
				if a.Kind == domain.ActionLogWouldHave {
					note = a.Detail
				}
			}
			if !strings.HasPrefix(note, "habría hecho: ") || !strings.Contains(note, "isolate_full") || !strings.Contains(note, "4242") {
				t.Fatalf("critical note: %q", note)
			}
			high := domain.Decide(up(domain.LevelHigh, 1, "x.exe"), tc.p, domain.HostProfile{}, domain.KillSwitch{Active: tc.ks})
			var hnote string
			for _, a := range high {
				if a.Kind == domain.ActionLogWouldHave {
					hnote = a.Detail
				}
			}
			if hnote != "habría pedido aprobación" {
				t.Fatalf("high note: %q", hnote)
			}
		})
	}
}

func TestDecideProtectedShadowSaysApprovalForIsolation(t *testing.T) {
	t.Parallel()
	as := domain.Decide(up(domain.LevelCritical, 10, "x.exe"), domain.DefaultPolicy(), domain.HostProfile{Protected: true}, domain.KillSwitch{})
	for _, a := range as {
		if a.Kind == domain.ActionLogWouldHave && strings.Contains(a.Detail, "isolate_full") {
			t.Fatalf("protected host would never auto-isolate: %q", a.Detail)
		}
	}
}

func TestDecideOnlyOnUpwardLevelChange(t *testing.T) {
	t.Parallel()
	steady := domain.Assessment{Level: domain.LevelCritical, Previous: domain.LevelCritical, PID: 10, Image: "x.exe"}
	if as := domain.Decide(steady, enforce(), domain.HostProfile{}, domain.KillSwitch{}); len(as) != 0 {
		t.Fatalf("no change, no decision: %v", kinds(as))
	}
	down := domain.Assessment{Level: domain.LevelHigh, Previous: domain.LevelCritical, Changed: true}
	if as := domain.Decide(down, enforce(), domain.HostProfile{}, domain.KillSwitch{}); len(as) != 0 {
		t.Fatalf("dropping a level triggers nothing: %v", kinds(as))
	}
}

// Full table: mode x auto x protected x level x kill switch.
func TestDecideAutoEnabledMeansActingWithoutHuman(t *testing.T) {
	t.Parallel()
	for _, mode := range []domain.Mode{domain.ModeShadow, domain.ModeEnforce} {
		for _, auto := range []bool{false, true} {
			for _, prot := range []bool{false, true} {
				for _, lvl := range []domain.Level{domain.LevelLow, domain.LevelMedium, domain.LevelHigh, domain.LevelCritical} {
					for _, ks := range []bool{false, true} {
						got := kinds(domain.Decide(up(lvl, 10, "x.exe"),
							domain.Policy{Mode: mode, AutoEnabled: auto},
							domain.HostProfile{Protected: prot}, domain.KillSwitch{Active: ks}))
						var want []domain.ActionKind
						inc := domain.ActionOpenIncident
						switch {
						case lvl < domain.LevelHigh:
							want = nil
						case mode == domain.ModeShadow || ks:
							want = []domain.ActionKind{inc, domain.ActionLogWouldHave}
						case !auto, lvl == domain.LevelHigh: // human in the loop
							want = []domain.ActionKind{inc, domain.ActionRequestApproval}
						case prot:
							want = []domain.ActionKind{inc, domain.ActionKillTree, domain.ActionCutSMB, domain.ActionRequestApproval}
						default:
							want = []domain.ActionKind{inc, domain.ActionKillTree, domain.ActionCutSMB, domain.ActionIsolateFull}
						}
						if !slices.Equal(got, want) {
							t.Errorf("mode=%v auto=%v prot=%v lvl=%v ks=%v: got %v want %v", mode, auto, prot, lvl, ks, got, want)
						}
					}
				}
			}
		}
	}
}

func TestEnginePropagatesImage(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	a := e.Observe(domain.Signal{Type: domain.CanaryModified, At: t0, PID: 9, Image: "evil.exe"}, t0)
	if a.Image != "evil.exe" || a.PID != 9 {
		t.Fatalf("attribution lost: %+v", a)
	}
}
