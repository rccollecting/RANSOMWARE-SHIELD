package domain

import (
	"fmt"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// IncidentStatus es el estado de un incidente (design §5.3).
type IncidentStatus string

const (
	StatusOpen             IncidentStatus = "open"
	StatusAwaitingApproval IncidentStatus = "awaiting_approval"
	StatusContained        IncidentStatus = "contained"
	StatusResolved         IncidentStatus = "resolved"
	StatusFalsePositive    IncidentStatus = "false_positive"
)

// Valid informa si s es un estado conocido.
func (s IncidentStatus) Valid() bool {
	switch s {
	case StatusOpen, StatusAwaitingApproval, StatusContained, StatusResolved, StatusFalsePositive:
		return true
	}
	return false
}

// IsActive informa si el incidente cuenta como "abierto" (uno por host).
func (s IncidentStatus) IsActive() bool {
	switch s {
	case StatusOpen, StatusAwaitingApproval, StatusContained:
		return true
	}
	return false
}

// Incident es un incidente de un host.
type Incident struct {
	ID        string
	TenantID  string
	HostID    string
	Hostname  string
	Status    IncidentStatus
	Level     shieldv1.Level
	MaxScore  int
	Title     string
	OpenedAt  time.Time
	UpdatedAt time.Time
	ClosedAt  *time.Time
	Shadow    bool
	WouldHave []shieldv1.Action
}

// transiciones permitidas. E1 solo expone open, resolved y false_positive a
// la API; los estados de E2 quedan modelados para que la máquina sea una sola.
var transitions = map[IncidentStatus][]IncidentStatus{
	StatusOpen:             {StatusAwaitingApproval, StatusContained, StatusResolved, StatusFalsePositive},
	StatusAwaitingApproval: {StatusOpen, StatusContained, StatusResolved, StatusFalsePositive},
	StatusContained:        {StatusResolved, StatusFalsePositive},
	StatusResolved:         {StatusOpen},
	StatusFalsePositive:    {StatusOpen},
}

// E1ManualStatuses son los estados que un usuario puede fijar en E1.
var E1ManualStatuses = []IncidentStatus{StatusOpen, StatusResolved, StatusFalsePositive}

// CanTransition informa si se puede pasar de from a to.
func CanTransition(from, to IncidentStatus) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// ManualTransition valida un cambio de estado pedido por un usuario en E1 y
// lo aplica sobre inc. Devuelve un *Error con código validation o conflict.
func ManualTransition(inc *Incident, to IncidentStatus, now time.Time) error {
	allowed := false
	for _, s := range E1ManualStatuses {
		if s == to {
			allowed = true
		}
	}
	if !allowed {
		return Errf(CodeValidation, "en la Entrega 1 solo se puede pasar a open, resolved o false_positive")
	}
	if inc.Status == to {
		return Errf(CodeConflict, "el incidente ya está en estado %s", to)
	}
	if !CanTransition(inc.Status, to) {
		return Errf(CodeConflict, "no se puede pasar de %s a %s", inc.Status, to)
	}
	inc.Status = to
	inc.UpdatedAt = now
	if to.IsActive() {
		inc.ClosedAt = nil
	} else {
		t := now
		inc.ClosedAt = &t
	}
	return nil
}

// OpensIncident informa si una decisión abre (o actualiza) un incidente.
func OpensIncident(l shieldv1.Level) bool {
	return l == shieldv1.LevelHigh || l == shieldv1.LevelCritical
}

// IsShadowDecision informa si la decisión se tomó en sombra: modo shadow o
// todas sus acciones son "habría".
func IsShadowDecision(d shieldv1.Decision) bool {
	if d.Mode == shieldv1.ModeShadow {
		return true
	}
	if len(d.Actions) == 0 {
		return false
	}
	for _, a := range d.Actions {
		if !a.WouldHave {
			return false
		}
	}
	return true
}

// NewIncidentFromDecision arma un incidente nuevo a partir de una decisión
// High o Critical.
func NewIncidentFromDecision(tenantID, hostID, hostname string, d shieldv1.Decision, now time.Time) Incident {
	inc := Incident{
		ID:        NewID(),
		TenantID:  tenantID,
		HostID:    hostID,
		Hostname:  hostname,
		Status:    StatusOpen,
		Level:     d.Level,
		MaxScore:  d.Score,
		OpenedAt:  now,
		UpdatedAt: now,
		Shadow:    IsShadowDecision(d),
		WouldHave: mergeActions(nil, d.Actions),
	}
	inc.Title = IncidentTitle(inc.Level, hostname, inc.Shadow, inc.WouldHave)
	return inc
}

// ApplyDecision suma una decisión a un incidente abierto: sube el nivel (nunca
// lo baja), el score máximo y las acciones. Devuelve true si cambió el nivel.
func ApplyDecision(inc *Incident, d shieldv1.Decision, now time.Time) (levelChanged bool) {
	if d.Level.Rank() > inc.Level.Rank() {
		inc.Level = d.Level
		levelChanged = true
	}
	if d.Score > inc.MaxScore {
		inc.MaxScore = d.Score
	}
	if OpensIncident(d.Level) {
		inc.WouldHave = mergeActions(inc.WouldHave, d.Actions)
		if IsShadowDecision(d) {
			inc.Shadow = true
		}
	}
	inc.UpdatedAt = now
	inc.Title = IncidentTitle(inc.Level, inc.Hostname, inc.Shadow, inc.WouldHave)
	return levelChanged
}

// NewHeartbeatLostIncident abre un incidente del lado servidor cuando un host
// deja de reportar (design §4.7).
func NewHeartbeatLostIncident(tenantID, hostID, hostname string, lastScore int, now time.Time) Incident {
	return Incident{
		ID:        NewID(),
		TenantID:  tenantID,
		HostID:    hostID,
		Hostname:  hostname,
		Status:    StatusOpen,
		Level:     shieldv1.LevelMedium,
		MaxScore:  lastScore,
		Title:     fmt.Sprintf("Sin contacto: %s dejó de enviar heartbeat (posible sabotaje)", hostname),
		OpenedAt:  now,
		UpdatedAt: now,
		Shadow:    true,
		WouldHave: []shieldv1.Action{},
	}
}

func mergeActions(cur, add []shieldv1.Action) []shieldv1.Action {
	out := append([]shieldv1.Action{}, cur...)
	for _, a := range add {
		dup := false
		for _, c := range out {
			if c.Kind == a.Kind && c.WouldHave == a.WouldHave {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, a)
		}
	}
	return out
}

var actionPhrases = map[shieldv1.ActionKind][2]string{
	// [0] = sombra ("habría ..."), [1] = ejecutada
	shieldv1.ActionRequestApproval: {"pedido aprobación humana", "pidió aprobación humana"},
	shieldv1.ActionKillProcess:     {"matado el proceso", "mató el proceso"},
	shieldv1.ActionCutSMB:          {"cortado SMB saliente", "cortó SMB saliente"},
	shieldv1.ActionIsolateFull:     {"aislado el host", "aisló el host"},
}

// IncidentTitle arma el título. En sombra dice qué HABRÍA hecho.
func IncidentTitle(level shieldv1.Level, hostname string, shadow bool, actions []shieldv1.Action) string {
	lv := levelLabel(level)
	if hostname == "" {
		hostname = "host desconocido"
	}
	var parts []string
	order := []shieldv1.ActionKind{shieldv1.ActionRequestApproval, shieldv1.ActionKillProcess, shieldv1.ActionCutSMB, shieldv1.ActionIsolateFull}
	for _, k := range order {
		for _, a := range actions {
			if a.Kind != k {
				continue
			}
			ph := actionPhrases[k]
			if a.WouldHave || shadow {
				parts = append(parts, ph[0])
			} else {
				parts = append(parts, ph[1])
			}
			break
		}
	}
	if shadow {
		if len(parts) == 0 {
			return fmt.Sprintf("%s en %s (modo sombra): sin acciones", lv, hostname)
		}
		return fmt.Sprintf("%s en %s (modo sombra): habría %s", lv, hostname, joinES(parts))
	}
	if len(parts) == 0 {
		return fmt.Sprintf("%s en %s", lv, hostname)
	}
	return fmt.Sprintf("%s en %s: %s", lv, hostname, joinES(parts))
}

func levelLabel(l shieldv1.Level) string {
	switch l {
	case shieldv1.LevelCritical:
		return "Critical"
	case shieldv1.LevelHigh:
		return "High"
	case shieldv1.LevelMedium:
		return "Medium"
	}
	return "Sin riesgo"
}

func joinES(parts []string) string {
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " y " + parts[len(parts)-1]
}
