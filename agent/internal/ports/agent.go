package ports

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Puertos del núcleo del agente: persistencia local, canal con el servidor,
// protección de secretos y vigilancia cruzada de servicios. Los implementan
// adapters/store, adapters/transport, adapters/windows/{dpapi,svc} y los
// dobles de adapters/fake.

// Identity es la identidad del agente que deja el enrolamiento. La clave
// privada TLS y el secreto break-glass viajan solo cifrados (DPAPI de
// máquina); el token de enrolamiento nunca se guarda.
type Identity struct {
	AgentID          string               `json:"agent_id"`
	TenantID         string               `json:"tenant_id"`
	Hostname         string               `json:"hostname"`
	ServerURL        string               `json:"server_url"`
	AgentsURL        string               `json:"agents_url"`
	CertPEM          string               `json:"cert_pem"`
	CAChainPEM       string               `json:"ca_chain_pem"`
	KeyBlob          []byte               `json:"key_blob"`        // DPAPI(PKCS#8 DER de la clave P-256)
	BreakglassBlob   []byte               `json:"breakglass_blob"` // DPAPI(32 bytes)
	TenantKeys       []shieldv1.TenantKey `json:"tenant_keys"`
	ServerIPs        []string             `json:"server_ips"`
	ServerCAPEM      string               `json:"server_ca_pem,omitempty"` // contenido de --server-ca-file
	CAPin            string               `json:"ca_pin,omitempty"`        // sha256:<hex> del SPKI
	HeartbeatSeconds int                  `json:"heartbeat_seconds"`
	EnrolledAt       time.Time            `json:"enrolled_at"`
}

// PolicyRecord es la política cacheada: el sobre firmado tal cual llegó
// (se re-verifica al cargar) más seq y versión aplicados.
type PolicyRecord struct {
	Envelope  shieldv1.SignedEnvelope `json:"envelope"`
	Seq       int64                   `json:"seq"`
	Version   int64                   `json:"version"`
	AppliedAt time.Time               `json:"applied_at"`
}

// OutboxItem es un evento encolado con su clave de orden estable.
type OutboxItem struct {
	Key   uint64
	Event shieldv1.AgentEvent
}

// AuditRecord es una entrada de la auditoría local encadenada por hash.
type AuditRecord struct {
	Seq      uint64              `json:"seq"`
	TS       time.Time           `json:"ts"`
	Entry    shieldv1.AuditEntry `json:"entry"`
	PrevHash string              `json:"prev_hash"`
	Hash     string              `json:"hash"`
}

// Store es la persistencia local (bbolt en C:\ProgramData\RansomwareShield\agent.db).
type Store interface {
	EventSink
	Enqueue(events ...shieldv1.AgentEvent) error
	PeekOutbox(max int) ([]OutboxItem, error)
	AckOutbox(keys []uint64) error
	OutboxLen() (int, error)

	SaveIdentity(id Identity) error
	LoadIdentity() (Identity, bool, error)

	SavePolicy(rec PolicyRecord) error
	LoadPolicy() (PolicyRecord, bool, error)

	// RecordAudit agrega una entrada append-only a la auditoría local y, si
	// evt no es nil, la encola en el outbox en la misma transacción.
	RecordAudit(ts time.Time, e shieldv1.AuditEntry, evt *shieldv1.AgentEvent) (AuditRecord, error)

	// Estado chico en JSON (máximo de score, último heartbeat, offset de reloj...).
	PutState(key string, v any) error
	GetState(key string, v any) (bool, error)
}

// ControlPlane es el canal HTTPS + mTLS con agents_url (ADR 0001).
type ControlPlane interface {
	Heartbeat(ctx context.Context, req shieldv1.HeartbeatRequest) (shieldv1.HeartbeatResponse, error)
	SendEvents(ctx context.Context, b shieldv1.EventBatch) (shieldv1.EventBatchResult, error)
	FetchPolicy(ctx context.Context) (shieldv1.SignedEnvelope, error)
	FetchCommands(ctx context.Context) ([]shieldv1.SignedEnvelope, error)
	RenewCert(ctx context.Context, req shieldv1.CertRenewRequest) (shieldv1.CertRenewResponse, error)
	// SetClientCertificate cambia el certificado de cliente en caliente
	// (renovación) y cierra las conexiones ociosas.
	SetClientCertificate(cert tls.Certificate)
}

// Enroller habla con POST <server-url>/api/v1/agent/enroll (sin mTLS).
type Enroller interface {
	Enroll(ctx context.Context, req shieldv1.EnrollRequest) (shieldv1.EnrollResponse, error)
}

// SecretProtector cifra secretos en reposo (DPAPI de máquina en Windows).
type SecretProtector interface {
	Protect(plain []byte) ([]byte, error)
	Unprotect(blob []byte) ([]byte, error)
}

// HostInfo describe el equipo para el enrolamiento y el heartbeat.
type HostInfo struct {
	Hostname  string
	OSVersion string
	MachineID string
}

// ServiceController consulta y arranca servicios (SCM) para la vigilancia
// cruzada ShieldAgent <-> ShieldWatchdog.
type ServiceController interface {
	// State devuelve "running", "stopped", "start_pending", "stop_pending",
	// "paused", "missing" (no existe) u otro estado del SCM.
	State(name string) (string, error)
	Start(name string) error
}

// TamperEvent es algo que vio el watchdog (o el agente sobre el watchdog)
// y que termina en una señal agent_tamper.
type TamperEvent struct {
	TS     time.Time `json:"ts"`
	Source string    `json:"source"` // "watchdog" o "agent"
	What   string    `json:"what"`   // peer_stopped, peer_missing, ...
	Peer   string    `json:"peer,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// TamperRecorder guarda eventos de tamper (lo usa el watchdog).
type TamperRecorder interface {
	Record(ev TamperEvent) error
}

// TamperInbox entrega al agente los eventos que dejó el watchdog.
type TamperInbox interface {
	Drain() ([]TamperEvent, error)
}

// StatusError es una respuesta HTTP no exitosa del servidor.
type StatusError struct {
	Status  int
	Code    string
	Message string
}

func (e *StatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("servidor respondió %d (%s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("servidor respondió %d: %s", e.Status, e.Message)
}

// Temporary informa si conviene reintentar igual (5xx, 503, 408, 429).
func (e *StatusError) Temporary() bool {
	return e.Status >= 500 || e.Status == http.StatusRequestTimeout || e.Status == http.StatusTooManyRequests
}

// Poison informa si el servidor rechazó el contenido (reintentar igual no sirve).
func (e *StatusError) Poison() bool {
	return e.Status == http.StatusBadRequest || e.Status == http.StatusRequestEntityTooLarge ||
		e.Status == http.StatusUnprocessableEntity
}
