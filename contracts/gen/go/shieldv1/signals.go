package shieldv1

import "time"

// SignalType es el tipo cerrado de señal que emite un sensor del agente.
type SignalType string

const (
	SigCanaryModified          SignalType = "canary_modified"
	SigCanaryShareRemote       SignalType = "canary_share_remote"
	SigMassFileModification    SignalType = "mass_file_modification"
	SigExtensionChangeBurst    SignalType = "extension_change_burst"
	SigRansomNoteCreated       SignalType = "ransom_note_created"
	SigShadowCopyDeleteCmd     SignalType = "shadow_copy_delete_cmd"
	SigBcdeditRecoveryDisabled SignalType = "bcdedit_recovery_disabled"
	SigBackupCatalogDeleteCmd  SignalType = "backup_catalog_delete_cmd"
	SigShadowCopyCountDrop     SignalType = "shadow_copy_count_drop"
	SigBackupServiceStopped    SignalType = "backup_service_stopped"
	SigDefenderDetection       SignalType = "defender_detection"
	SigDefenderCFABlock        SignalType = "defender_cfa_block"
	SigDefenderTamper          SignalType = "defender_tamper"
	SigAgentTamper             SignalType = "agent_tamper"
	SigIntelHashMatch          SignalType = "intel_hash_match"
)

// AllSignalTypes lista los tipos conocidos, en orden estable.
var AllSignalTypes = []SignalType{
	SigCanaryModified, SigCanaryShareRemote, SigMassFileModification,
	SigExtensionChangeBurst, SigRansomNoteCreated, SigShadowCopyDeleteCmd,
	SigBcdeditRecoveryDisabled, SigBackupCatalogDeleteCmd, SigShadowCopyCountDrop,
	SigBackupServiceStopped, SigDefenderDetection, SigDefenderCFABlock,
	SigDefenderTamper, SigAgentTamper, SigIntelHashMatch,
}

// Known informa si t es un tipo de señal del contrato.
func (t SignalType) Known() bool {
	for _, k := range AllSignalTypes {
		if k == t {
			return true
		}
	}
	return false
}

// Level es el nivel de riesgo de un host.
type Level string

const (
	LevelNone     Level = "none"
	LevelMedium   Level = "medium"
	LevelHigh     Level = "high"
	LevelCritical Level = "critical"
)

// Rank ordena los niveles (none=0 ... critical=3).
func (l Level) Rank() int {
	switch l {
	case LevelMedium:
		return 1
	case LevelHigh:
		return 2
	case LevelCritical:
		return 3
	default:
		return 0
	}
}

// Signal es una observación normalizada de un sensor.
type Signal struct {
	ID          string            `json:"id"`
	TS          time.Time         `json:"ts"`
	Type        SignalType        `json:"type"`
	Severity    float64           `json:"severity"`
	Confidence  float64           `json:"confidence"`
	P           float64           `json:"p"`
	PID         uint32            `json:"pid,omitempty"`
	Image       string            `json:"image,omitempty"`
	ImageSHA256 string            `json:"image_sha256,omitempty"`
	Signer      string            `json:"signer,omitempty"`
	Path        string            `json:"path,omitempty"`
	Allowed     bool              `json:"allowed"`
	Detail      map[string]string `json:"detail,omitempty"`
}

// Contributor es el aporte de un tipo de señal al score de un host.
type Contributor struct {
	Type SignalType `json:"type"`
	P    float64    `json:"p"`
	N    int        `json:"n"`
}

// ActionKind es una acción de respuesta. En E1 todas van con WouldHave=true.
type ActionKind string

const (
	ActionRequestApproval ActionKind = "request_approval"
	ActionKillProcess     ActionKind = "kill_process"
	ActionCutSMB          ActionKind = "cut_smb"
	ActionIsolateFull     ActionKind = "isolate_full"
)

// Action es una acción decidida (o que "habría" hecho en sombra).
type Action struct {
	Kind      ActionKind `json:"kind"`
	WouldHave bool       `json:"would_have"`
	TargetPID uint32     `json:"target_pid,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

// Mode es el modo de operación del agente.
type Mode string

const (
	ModeShadow  Mode = "shadow"
	ModeEnforce Mode = "enforce"
)

// Decision es un cambio de nivel de riesgo del host.
type Decision struct {
	ID              string        `json:"id"`
	TS              time.Time     `json:"ts"`
	Level           Level         `json:"level"`
	PrevLevel       Level         `json:"prev_level"`
	Score           int           `json:"score"`
	Contributors    []Contributor `json:"contributors"`
	Mode            Mode          `json:"mode"`
	Protected       bool          `json:"protected"`
	Actions         []Action      `json:"actions"`
	AttributedPID   uint32        `json:"attributed_pid,omitempty"`
	AttributedImage string        `json:"attributed_image,omitempty"`
	PolicyVersion   int64         `json:"policy_version"`
}

// AuditKind es el tipo de una entrada de auditoría local del agente.
type AuditKind string

const (
	AuditPolicyApplied           AuditKind = "policy_applied"
	AuditPolicyRejectedGuardrail AuditKind = "policy_rejected_guardrail"
	AuditPolicyRejectedSignature AuditKind = "policy_rejected_signature"
	AuditPolicyReductionApplied  AuditKind = "policy_reduction_applied"
	AuditAgentStarted            AuditKind = "agent_started"
	AuditAgentStopped            AuditKind = "agent_stopped"
	AuditTamper                  AuditKind = "tamper"
	AuditCanaryPlaced            AuditKind = "canary_placed"
	AuditCanarySkippedSync       AuditKind = "canary_skipped_sync"
	AuditCommandRejected         AuditKind = "command_rejected"
	AuditOutboxEventDropped      AuditKind = "outbox_event_dropped"
)

// AuditEntry es una entrada de auditoría local que el agente sube al servidor.
type AuditEntry struct {
	Kind    AuditKind         `json:"kind"`
	Message string            `json:"message"`
	Detail  map[string]string `json:"detail,omitempty"`
}

// EventKind discrimina el contenido de un AgentEvent.
type EventKind string

const (
	EventSignal   EventKind = "signal"
	EventDecision EventKind = "decision"
	EventAudit    EventKind = "audit"
	EventResponse EventKind = "response"
)

// AgentEvent es la unidad que viaja por el outbox. ID es un UUID: el servidor
// deduplica por ID, así el outbox puede reintentar sin duplicar.
type AgentEvent struct {
	ID       string      `json:"id"`
	Kind     EventKind   `json:"kind"`
	TS       time.Time   `json:"ts"`
	Signal   *Signal     `json:"signal,omitempty"`
	Decision *Decision   `json:"decision,omitempty"`
	Audit    *AuditEntry `json:"audit,omitempty"`
}

// EventBatch es el cuerpo de POST /v1/agent/events.
type EventBatch struct {
	Events []AgentEvent `json:"events"`
}

// EventBatchResult es la respuesta de POST /v1/agent/events.
type EventBatchResult struct {
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
	Rejected   int `json:"rejected"`
}
