package domain

import (
	"fmt"
	"strings"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// HostProfile es lo que el decisor sabe del host.
type HostProfile struct {
	AgentID   string
	Protected bool // etiqueta `protegido` (S3) en host_overrides.protected
}

// ProfileFor arma el perfil del host desde la política.
func ProfileFor(p shieldv1.Policy, agentID string) HostProfile {
	return HostProfile{AgentID: agentID, Protected: p.IsProtected(agentID)}
}

// KillSwitch es el estado del kill switch verificado (E2). En E1 no se
// procesa: el modo ya es siempre sombra.
type KillSwitch struct {
	Active bool
	Epoch  int64
}

// EffectiveMode devuelve el modo con el que se decide. En el build E1 es
// SIEMPRE sombra (no hay ejecutor). La regla completa (E2) es: enforce solo
// con mode=enforce, auto_enabled=true y sin kill switch.
func EffectiveMode(p shieldv1.Policy, ks KillSwitch) shieldv1.Mode {
	if ShadowOnlyBuild {
		return E1Mode
	}
	if ks.Active || p.Mode != shieldv1.ModeEnforce || !p.Response.AutoEnabled {
		return shieldv1.ModeShadow
	}
	return shieldv1.ModeEnforce
}

// Procesos que nunca se matan (design §4.4).
var criticalImages = map[string]bool{
	"system": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true,
	"services.exe": true, "lsass.exe": true, "winlogon.exe": true,
}

// IsCriticalProcess informa si el proceso es crítico del sistema. Un binario
// llamado lsass.exe fuera de System32 NO es el lsass real.
func IsCriticalProcess(pid uint32, image string) bool {
	if pid <= 4 {
		return true
	}
	img := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(image), "/", `\`))
	base := img
	if i := strings.LastIndex(img, `\`); i >= 0 {
		base = img[i+1:]
	}
	if !criticalImages[base] {
		return false
	}
	return !strings.Contains(img, `\`) || strings.Contains(img, `\windows\system32\`)
}

// Decide es la función pura de §4.4. Solo devuelve acciones cuando el nivel
// SUBE (las decisiones se emiten en cambios de nivel; bajar no acciona).
//
//	High:               pedir aprobación humana, sin acción de red.
//	Critical normal:    matar el árbol del PID atribuido, cortar SMB, aislar.
//	Critical protegido: matar, cortar SMB y pedir aprobación para aislar.
//	Sombra/kill switch: lo mismo con would_have=true ("habría hecho").
//
// Nunca se mata un proceso crítico ni sin atribución. En E1 todas las
// acciones salen con would_have=true.
func Decide(a Assessment, p shieldv1.Policy, h HostProfile, ks KillSwitch) []shieldv1.Action {
	actions := []shieldv1.Action{}
	if !a.Changed || a.Level.Rank() <= a.PrevLevel.Rank() {
		return actions
	}
	shadow := EffectiveMode(p, ks) == shieldv1.ModeShadow
	switch a.Level {
	case shieldv1.LevelHigh:
		actions = append(actions, action(shadow, shieldv1.ActionRequestApproval, 0,
			"pedir aprobación humana (High): incidente sin acción de red"))
	case shieldv1.LevelCritical:
		if a.AttributedPID != 0 && !IsCriticalProcess(a.AttributedPID, a.AttributedImage) {
			actions = append(actions, action(shadow, shieldv1.ActionKillProcess, a.AttributedPID,
				fmt.Sprintf("matar el árbol del PID %d (%s)", a.AttributedPID, displayImage(a.AttributedImage))))
		}
		actions = append(actions, action(shadow, shieldv1.ActionCutSMB, 0, "etapa 1: cortar SMB saliente (445/139)"))
		if h.Protected {
			actions = append(actions, action(shadow, shieldv1.ActionRequestApproval, 0,
				"pedir aprobación humana para el aislamiento total (host protegido)"))
		} else {
			actions = append(actions, action(shadow, shieldv1.ActionIsolateFull, 0, "etapa 2: aislamiento total"))
		}
	}
	if ShadowOnlyBuild {
		for i := range actions {
			actions[i].WouldHave = true
		}
	}
	return actions
}

func action(shadow bool, k shieldv1.ActionKind, pid uint32, what string) shieldv1.Action {
	reason := what
	if shadow {
		if k == shieldv1.ActionRequestApproval {
			reason = "habría pedido: " + what
		} else {
			reason = "habría hecho: " + what
		}
	}
	return shieldv1.Action{Kind: k, WouldHave: shadow, TargetPID: pid, Reason: reason}
}

func displayImage(img string) string {
	if strings.TrimSpace(img) == "" {
		return "imagen desconocida"
	}
	return img
}

// BuildDecision arma la decisión que viaja al servidor para un cambio de
// nivel. id lo genera el llamador (UUID).
func BuildDecision(id string, a Assessment, p shieldv1.Policy, h HostProfile, ks KillSwitch) shieldv1.Decision {
	contribs := a.Contributors
	if contribs == nil {
		contribs = []shieldv1.Contributor{}
	}
	return shieldv1.Decision{
		ID:              id,
		TS:              a.TS,
		Level:           a.Level,
		PrevLevel:       a.PrevLevel,
		Score:           a.Score,
		Contributors:    contribs,
		Mode:            EffectiveMode(p, ks),
		Protected:       h.Protected,
		Actions:         Decide(a, p, h, ks),
		AttributedPID:   a.AttributedPID,
		AttributedImage: a.AttributedImage,
		PolicyVersion:   p.Version,
	}
}
