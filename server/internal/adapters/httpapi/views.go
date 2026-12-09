package httpapi

import (
	"encoding/json"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

// Vistas JSON con la forma exacta del contrato (arrays nunca nulos).

type userView struct {
	ID           string      `json:"id"`
	Email        string      `json:"email"`
	Role         domain.Role `json:"role"`
	TenantID     string      `json:"tenant_id"`
	TenantName   string      `json:"tenant_name"`
	TOTPEnrolled bool        `json:"totp_enrolled"`
	Disabled     bool        `json:"disabled"`
	LockedUntil  *time.Time  `json:"locked_until"`
	CreatedAt    time.Time   `json:"created_at"`
	LastLoginAt  *time.Time  `json:"last_login_at"`
}

func toUser(u domain.User, tenantName string, now time.Time) userView {
	v := userView{ID: u.ID, Email: u.Email, Role: u.Role, TenantID: u.TenantID, TenantName: tenantName,
		TOTPEnrolled: u.TOTPEnrolled(), Disabled: u.Disabled, CreatedAt: u.CreatedAt, LastLoginAt: u.LastLoginAt}
	if u.TenantName != "" {
		v.TenantName = u.TenantName
	}
	if u.IsLocked(now) {
		v.LockedUntil = u.LockedUntil
	}
	return v
}

type meView struct {
	User      userView `json:"user"`
	CSRFToken string   `json:"csrf_token"`
}

type hostView struct {
	ID                     string            `json:"id"`
	Hostname               string            `json:"hostname"`
	OSVersion              string            `json:"os_version"`
	AgentVersion           string            `json:"agent_version"`
	Protected              bool              `json:"protected"`
	Mode                   shieldv1.Mode     `json:"mode"`
	IsolationState         string            `json:"isolation_state"`
	LastSeenAt             *time.Time        `json:"last_seen_at"`
	Online                 bool              `json:"online"`
	Score                  int               `json:"score"`
	Level                  shieldv1.Level    `json:"level"`
	MaxScore24h            int               `json:"max_score_24h"`
	PolicyVersionApplied   int64             `json:"policy_version_applied"`
	PolicyVersionCurrent   int64             `json:"policy_version_current"`
	EnrolledAt             time.Time         `json:"enrolled_at"`
	SkippedCanaryLocations []string          `json:"skipped_canary_locations"`
	Sensors                map[string]string `json:"sensors"`
}

func toHost(hi app.HostInfo) hostView {
	h := hi.Host
	v := hostView{ID: h.ID, Hostname: h.Hostname, OSVersion: h.OSVersion, AgentVersion: h.AgentVersion,
		Protected: h.Protected, Mode: h.Mode, IsolationState: h.IsolationState, LastSeenAt: h.LastSeenAt,
		Online: hi.Online, Score: h.Score, Level: h.Level, MaxScore24h: h.MaxScore24h,
		PolicyVersionApplied: h.PolicyVersionApplied, PolicyVersionCurrent: hi.PolicyVersionCurrent,
		EnrolledAt: h.EnrolledAt, SkippedCanaryLocations: h.SkippedCanaryLocations, Sensors: h.Sensors}
	if v.Mode == "" {
		v.Mode = shieldv1.ModeShadow
	}
	if v.Level == "" {
		v.Level = shieldv1.LevelNone
	}
	if v.IsolationState == "" {
		v.IsolationState = shieldv1.IsolationNone
	}
	if v.SkippedCanaryLocations == nil {
		v.SkippedCanaryLocations = []string{}
	}
	if v.Sensors == nil {
		v.Sensors = map[string]string{}
	}
	return v
}

type signalView struct {
	shieldv1.Signal
	HostID string `json:"host_id"`
}

type decisionView struct {
	shieldv1.Decision
	HostID string `json:"host_id"`
}

func toSignals(in []domain.SignalRecord) []signalView {
	out := make([]signalView, 0, len(in))
	for _, s := range in {
		out = append(out, signalView{Signal: s.Signal, HostID: s.HostID})
	}
	return out
}

func toDecisions(in []domain.DecisionRecord) []decisionView {
	out := make([]decisionView, 0, len(in))
	for _, d := range in {
		dv := decisionView{Decision: d.Decision, HostID: d.HostID}
		if dv.Contributors == nil {
			dv.Contributors = []shieldv1.Contributor{}
		}
		if dv.Actions == nil {
			dv.Actions = []shieldv1.Action{}
		}
		out = append(out, dv)
	}
	return out
}

type incidentView struct {
	ID        string                `json:"id"`
	HostID    string                `json:"host_id"`
	Hostname  string                `json:"hostname"`
	Status    domain.IncidentStatus `json:"status"`
	Level     shieldv1.Level        `json:"level"`
	MaxScore  int                   `json:"max_score"`
	Title     string                `json:"title"`
	OpenedAt  time.Time             `json:"opened_at"`
	UpdatedAt time.Time             `json:"updated_at"`
	ClosedAt  *time.Time            `json:"closed_at"`
	Shadow    bool                  `json:"shadow"`
	WouldHave []shieldv1.Action     `json:"would_have"`
}

func toIncident(i domain.Incident) incidentView {
	v := incidentView{ID: i.ID, HostID: i.HostID, Hostname: i.Hostname, Status: i.Status, Level: i.Level,
		MaxScore: i.MaxScore, Title: i.Title, OpenedAt: i.OpenedAt, UpdatedAt: i.UpdatedAt, ClosedAt: i.ClosedAt,
		Shadow: i.Shadow, WouldHave: i.WouldHave}
	if v.WouldHave == nil {
		v.WouldHave = []shieldv1.Action{}
	}
	return v
}

type incidentEventView struct {
	ID      string                   `json:"id"`
	TS      time.Time                `json:"ts"`
	Kind    domain.IncidentEventKind `json:"kind"`
	Actor   *string                  `json:"actor"`
	Message string                   `json:"message"`
	Data    json.RawMessage          `json:"data,omitempty"`
}

func toIncidentEvent(e domain.IncidentEvent) incidentEventView {
	v := incidentEventView{ID: e.ID, TS: e.TS, Kind: e.Kind, Message: e.Message}
	if e.Actor != "" {
		a := e.Actor
		v.Actor = &a
	}
	if len(e.Data) > 0 {
		v.Data = e.Data
	}
	return v
}

type incidentDetailView struct {
	Incident  incidentView        `json:"incident"`
	Events    []incidentEventView `json:"events"`
	Decisions []decisionView      `json:"decisions"`
	Signals   []signalView        `json:"signals"`
}

type alertView struct {
	ID           string           `json:"id"`
	TS           time.Time        `json:"ts"`
	HostID       *string          `json:"host_id"`
	Hostname     *string          `json:"hostname"`
	Kind         domain.AlertKind `json:"kind"`
	Message      string           `json:"message"`
	Acknowledged bool             `json:"acknowledged"`
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func toAlert(a domain.Alert) alertView {
	return alertView{ID: a.ID, TS: a.TS, HostID: strPtr(a.HostID), Hostname: strPtr(a.Hostname), Kind: a.Kind,
		Message: a.Message, Acknowledged: a.Acknowledged}
}

type tokenView struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	UsedAt     *time.Time `json:"used_at"`
	UsedByHost *string    `json:"used_by_host"`
	CreatedBy  *string    `json:"created_by"`
}

func toToken(t domain.EnrollmentToken) tokenView {
	return tokenView{ID: t.ID, Label: t.Label, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, UsedAt: t.UsedAt,
		UsedByHost: strPtr(t.UsedByHost), CreatedBy: strPtr(t.CreatedBy)}
}

type auditView struct {
	ID       int64           `json:"id"`
	TS       time.Time       `json:"ts"`
	Actor    *string         `json:"actor"`
	Action   string          `json:"action"`
	Target   *string         `json:"target"`
	Detail   json.RawMessage `json:"detail"`
	IP       *string         `json:"ip"`
	Hash     string          `json:"hash"`
	PrevHash string          `json:"prev_hash"`
}

func toAudit(e domain.AuditEntry) auditView {
	v := auditView{ID: e.ID, TS: e.TS, Actor: strPtr(e.Actor), Action: e.Action, Target: strPtr(e.Target),
		IP: strPtr(e.SourceIP), Hash: e.Hash, PrevHash: e.PrevHash, Detail: json.RawMessage("null")}
	if len(e.Payload) > 0 && json.Valid(e.Payload) {
		v.Detail = json.RawMessage(e.Payload)
	}
	return v
}

type tenantView struct {
	ID                  string        `json:"id"`
	Name                string        `json:"name"`
	Mode                shieldv1.Mode `json:"mode"`
	AutoResponseEnabled bool          `json:"auto_response_enabled"`
	CreatedAt           time.Time     `json:"created_at"`
}

func toTenant(t domain.Tenant) tenantView {
	m := t.Mode
	if m == "" {
		m = shieldv1.ModeShadow
	}
	return tenantView{ID: t.ID, Name: t.Name, Mode: m, AutoResponseEnabled: t.AutoResponseEnabled, CreatedAt: t.CreatedAt}
}

type dashboardView struct {
	HostsTotal    int            `json:"hosts_total"`
	HostsOnline   int            `json:"hosts_online"`
	HostsByLevel  map[string]int `json:"hosts_by_level"`
	IncidentsOpen int            `json:"incidents_open"`
	AlertsOpen    int            `json:"alerts_open"`
	PolicyVersion int64          `json:"policy_version"`
}

type policyInfoView struct {
	Version      int64              `json:"version"`
	Seq          int64              `json:"seq"`
	Body         shieldv1.Policy    `json:"body"`
	CreatedAt    time.Time          `json:"created_at"`
	CreatedBy    *string            `json:"created_by"`
	Reductions   []domain.Reduction `json:"reductions"`
	HostsTotal   int                `json:"hosts_total"`
	HostsApplied int                `json:"hosts_applied"`
}

func toPolicyInfo(p app.PolicyInfo) policyInfoView {
	v := policyInfoView{Version: p.Record.Version, Seq: p.Record.Seq, Body: normPolicy(p.Record.Body),
		CreatedAt: p.Record.CreatedAt, CreatedBy: strPtr(p.Record.CreatedBy), Reductions: p.Record.Reductions,
		HostsTotal: p.HostsTotal, HostsApplied: p.HostsApplied}
	if v.Reductions == nil {
		v.Reductions = []domain.Reduction{}
	}
	return v
}

func normPolicy(p shieldv1.Policy) shieldv1.Policy {
	if p.Allowlist == nil {
		p.Allowlist = []shieldv1.AllowlistEntry{}
	}
	if p.ServerIPs == nil {
		p.ServerIPs = []string{}
	}
	if p.MgmtIPs == nil {
		p.MgmtIPs = []string{}
	}
	if p.HostOverrides.Protected == nil {
		p.HostOverrides.Protected = []string{}
	}
	if p.Canaries.Locations == nil {
		p.Canaries.Locations = []string{}
	}
	if p.Weights == nil {
		p.Weights = map[string]shieldv1.Weight{}
	}
	return p
}

func toAllowlist(r domain.AllowlistRecord) shieldv1.AllowlistEntry { return r.AllowlistEntry }
