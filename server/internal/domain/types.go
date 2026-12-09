package domain

import (
	"encoding/json"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Tenant es un cliente (o el tenant de plataforma).
type Tenant struct {
	ID                  string
	Name                string
	IsPlatform          bool
	Mode                shieldv1.Mode
	AutoResponseEnabled bool
	EnvelopeSeq         int64
	CreatedAt           time.Time
}

// User es una cuenta local de la consola.
type User struct {
	ID             string
	TenantID       string
	TenantName     string
	Email          string
	PasswordHash   string
	Role           Role
	TOTPSecretEnc  string // vacío = sin TOTP enrolado
	TOTPPendingEnc string // secreto propuesto durante el enrolamiento
	TOTPLastStep   int64  // anti-reuso: último paso aceptado
	Disabled       bool
	FailedLogins   int
	LockedUntil    *time.Time
	CreatedAt      time.Time
	LastLoginAt    *time.Time
}

// TOTPEnrolled informa si el usuario ya tiene TOTP.
func (u User) TOTPEnrolled() bool { return u.TOTPSecretEnc != "" }

// IsLocked informa si la cuenta está bloqueada en now.
func (u User) IsLocked(now time.Time) bool {
	return u.LockedUntil != nil && now.Before(*u.LockedUntil)
}

// SessionKind distingue la pre-autenticación (contraseña ok, falta TOTP) de
// la sesión completa.
type SessionKind string

const (
	SessionPreAuth SessionKind = "pre"
	SessionFull    SessionKind = "full"
)

// Session es una sesión web. Solo se guarda el hash del token de la cookie.
type Session struct {
	ID         string
	TenantID   string
	UserID     string
	TokenHash  []byte
	Kind       SessionKind
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
	IP         string
	UserAgent  string
}

// Host es un equipo enrolado (agent id = host id).
type Host struct {
	ID                     string
	TenantID               string
	Hostname               string
	OSVersion              string
	AgentVersion           string
	MachineID              string
	Protected              bool
	Mode                   shieldv1.Mode
	IsolationState         string
	Score                  int
	Level                  shieldv1.Level
	MaxScore24h            int
	Sensors                map[string]string
	SkippedCanaryLocations []string
	OutboxPending          int
	PolicyVersionApplied   int64
	PolicySeqApplied       int64
	KillswitchEpochApplied int64
	CertSerial             string
	PrevCertSerial         string
	CertNotAfter           time.Time
	BreakglassSecretEnc    string
	EnrolledAt             time.Time
	LastSeenAt             *time.Time
	HeartbeatLostAt        *time.Time
	RevokedAt              *time.Time
}

// Online: último heartbeat dentro de 3 × heartbeat.
func (h Host) Online(now time.Time, heartbeat time.Duration) bool {
	return h.LastSeenAt != nil && now.Sub(*h.LastSeenAt) <= 3*heartbeat
}

// HeartbeatUpdate es lo que el agente informa en cada heartbeat.
type HeartbeatUpdate struct {
	shieldv1.HeartbeatRequest
	At time.Time
}

// EnrollmentToken es un token de un solo uso (se guarda el hash).
type EnrollmentToken struct {
	ID         string
	TenantID   string
	TokenHash  []byte
	Label      string
	CreatedBy  string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	UsedAt     *time.Time
	UsedByHost string
}

// MaxEnrollmentTokenTTL es el TTL máximo de un token (design §5.4).
const MaxEnrollmentTokenTTL = 72 * time.Hour

// AlertKind es el tipo de alerta del contrato.
type AlertKind string

const (
	AlertPolicyRejectedGuardrail AlertKind = "policy_rejected_guardrail"
	AlertPolicyRejectedSignature AlertKind = "policy_rejected_signature"
	AlertTamper                  AlertKind = "tamper"
	AlertHeartbeatLost           AlertKind = "heartbeat_lost"
)

// Alert es una alerta para el tenant.
type Alert struct {
	ID           string
	TenantID     string
	TS           time.Time
	HostID       string
	Hostname     string
	Kind         AlertKind
	Message      string
	Acknowledged bool
}

// AllowlistRecord es una entrada de allowlist con sus metadatos.
type AllowlistRecord struct {
	shieldv1.AllowlistEntry
	TenantID  string
	CreatedBy string
	CreatedAt time.Time
}

// PolicyRecord es una versión firmada de la política.
type PolicyRecord struct {
	TenantID   string
	Version    int64
	Seq        int64
	Body       shieldv1.Policy
	Envelope   shieldv1.SignedEnvelope
	Reductions []Reduction
	CreatedBy  string
	CreatedAt  time.Time
}

// Reduction refleja policyguard.Reduction sin importar el paquete en el dominio.
type Reduction struct {
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

// TenantKey es una clave Ed25519 de firma del tenant.
type TenantKey struct {
	TenantID      string
	KID           string
	PublicKey     []byte
	PrivateKeyEnc string
	Active        bool
	CreatedAt     time.Time
}

// SignalRecord es una señal recibida de un agente.
type SignalRecord struct {
	shieldv1.Signal
	EventID    string
	HostID     string
	IncidentID string
}

// DecisionRecord es una decisión recibida de un agente.
type DecisionRecord struct {
	shieldv1.Decision
	EventID    string
	HostID     string
	IncidentID string
}

// AgentAuditRecord es una entrada de auditoría local subida por el agente.
type AgentAuditRecord struct {
	EventID string
	HostID  string
	TS      time.Time
	Entry   shieldv1.AuditEntry
}

// IncidentEventKind es el tipo de evento de la línea de tiempo de un incidente.
type IncidentEventKind string

const (
	IncEventCreated       IncidentEventKind = "created"
	IncEventLevelChanged  IncidentEventKind = "level_changed"
	IncEventDecision      IncidentEventKind = "decision"
	IncEventStatusChanged IncidentEventKind = "status_changed"
	IncEventComment       IncidentEventKind = "comment"
	IncEventHeartbeatLost IncidentEventKind = "heartbeat_lost"
)

// IncidentEvent es una entrada de la línea de tiempo del incidente.
type IncidentEvent struct {
	ID         string
	TenantID   string
	IncidentID string
	TS         time.Time
	Kind       IncidentEventKind
	ActorID    string
	Actor      string
	Message    string
	Data       json.RawMessage
}

// Dashboard resume el estado del tenant.
type Dashboard struct {
	HostsTotal    int
	HostsOnline   int
	HostsByLevel  map[string]int
	IncidentsOpen int
	AlertsOpen    int
	PolicyVersion int64
}

// TenantRef identifica una fila de un tenant (resultado de las funciones
// SECURITY DEFINER entre tenants: solo ids).
type TenantRef struct {
	TenantID string
	ID       string
}
