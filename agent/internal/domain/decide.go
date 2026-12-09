package domain

import (
	"fmt"
	"strings"
)

// Mode is the agent operating mode. The zero value is shadow on purpose.
type Mode int

// Operating modes.
const (
	ModeShadow Mode = iota
	ModeEnforce
)

// Policy holds the fields Decide reads.
type Policy struct {
	Mode        Mode
	AutoEnabled bool
	Allowlist   Allowlist
}

// DefaultPolicy is shadow mode with automatic response off (design 4.4).
func DefaultPolicy() Policy { return Policy{Mode: ModeShadow, AutoEnabled: false} }

// HostProfile carries per-host policy overrides.
type HostProfile struct {
	Protected bool
}

// KillSwitch switches off AUTOMATIC response. Signed human commands are not
// decided here and are unaffected.
type KillSwitch struct {
	Active bool
}

// ActionKind is a decision output.
type ActionKind string

// Action kinds. Only KillTree, CutSMB and IsolateFull change the host.
const (
	ActionOpenIncident    ActionKind = "open_incident"
	ActionRequestApproval ActionKind = "request_approval"
	ActionKillTree        ActionKind = "kill_tree"
	ActionCutSMB          ActionKind = "cut_smb"
	ActionIsolateFull     ActionKind = "isolate_full"
	ActionLogWouldHave    ActionKind = "log_would_have"
)

// Action is one decided step.
type Action struct {
	Kind   ActionKind
	PID    uint32
	Detail string
}

// Executable reports whether the action changes the host (kill or network).
func (a Action) Executable() bool {
	switch a.Kind {
	case ActionKillTree, ActionCutSMB, ActionIsolateFull:
		return true
	}
	return false
}

var criticalProcesses = map[string]bool{
	"system": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true,
	"services.exe": true, "lsass.exe": true, "winlogon.exe": true,
}

// killable reports whether the attributed process may be killed: it must be
// attributed, not PID 4 (System, the remote SMB actor) and not critical.
// Allowlisted processes never reach here: their signals score p = 0.
func killable(a Assessment) bool {
	if a.PID == 0 || a.PID == 4 {
		return false
	}
	name := strings.ToLower(a.Image)
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		name = name[i+1:]
	}
	return !criticalProcesses[name]
}

// Decide is the pure response decision (design 4.4). It acts only when the
// level rises. Outside enforce mode, with automatic response off, or with the
// kill switch active, it returns only non-executable actions and a
// "would have done" record.
func Decide(a Assessment, p Policy, h HostProfile, ks KillSwitch) []Action {
	if !a.Changed || a.Level <= a.Previous || a.Level < LevelHigh {
		return nil
	}
	// Shadow mode and the kill switch only record. In enforce mode,
	// AutoEnabled means "may act without a human": when off, High and
	// Critical ask for human approval and nothing executes.
	live := p.Mode == ModeEnforce && !ks.Active
	responding := live && p.AutoEnabled
	out := []Action{{Kind: ActionOpenIncident}}

	if live && !p.AutoEnabled {
		return append(out, Action{Kind: ActionRequestApproval})
	}

	if a.Level == LevelHigh {
		if responding {
			return append(out, Action{Kind: ActionRequestApproval})
		}
		return append(out, Action{Kind: ActionLogWouldHave, Detail: "habría pedido aprobación"})
	}

	// Critical.
	var steps []Action
	if killable(a) {
		steps = append(steps, Action{Kind: ActionKillTree, PID: a.PID})
	}
	steps = append(steps, Action{Kind: ActionCutSMB})
	if h.Protected {
		steps = append(steps, Action{Kind: ActionRequestApproval, Detail: string(ActionIsolateFull)})
	} else {
		steps = append(steps, Action{Kind: ActionIsolateFull})
	}
	if responding {
		return append(out, steps...)
	}
	return append(out, Action{Kind: ActionLogWouldHave, Detail: describe(steps)})
}

func describe(steps []Action) string {
	parts := make([]string, 0, len(steps))
	for _, s := range steps {
		switch s.Kind {
		case ActionKillTree:
			parts = append(parts, fmt.Sprintf("kill_tree pid=%d", s.PID))
		case ActionRequestApproval:
			parts = append(parts, "request_isolation_approval")
		default:
			parts = append(parts, string(s.Kind))
		}
	}
	return "habría hecho: " + strings.Join(parts, ", ")
}
