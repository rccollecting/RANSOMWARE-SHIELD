// Package ports define las interfaces entre la aplicación del plano de control
// y sus adaptadores (Postgres, PKI, criptografía). La app solo conoce esto.
package ports

import (
	"context"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

// Clock permite tests deterministas.
type Clock interface{ Now() time.Time }

// SystemClock es el reloj real (UTC).
type SystemClock struct{}

// Now devuelve la hora actual en UTC.
func (SystemClock) Now() time.Time { return time.Now().UTC() }

// Sealer cifra en reposo con la master key (AEAD). aad ata el cifrado a su
// contexto (por ejemplo "totp:<user>") para que no se pueda mover de fila.
type Sealer interface {
	Seal(plain []byte, aad string) (string, error)
	Open(sealed string, aad string) ([]byte, error)
}

// PasswordHasher hashea contraseñas con argon2id.
type PasswordHasher interface {
	Hash(password string) (string, error)
	Verify(encoded, password string) (bool, error)
	// DummyVerify gasta el mismo tiempo que Verify (usuario inexistente).
	DummyVerify(password string)
}

// AgentIdentity es lo que sale de un certificado de agente verificado.
type AgentIdentity struct {
	TenantID string
	AgentID  string
	Serial   string // hex en minúsculas
	NotAfter time.Time
}

// IssuedCert es un certificado de agente recién emitido.
type IssuedCert struct {
	CertPEM  []byte
	Serial   string
	NotAfter time.Time
}

// CertAuthority es la CA emisora de agentes (online).
type CertAuthority interface {
	// IssueAgentCert valida el CSR (solo P-256) y emite un cert de cliente de
	// 30 días con SAN URI urn:shield:tenant:<t>:agent:<a>.
	IssueAgentCert(csrPEM []byte, tenantID, agentID string, now time.Time) (IssuedCert, error)
	// VerifyAgentCert verifica cadena contra la CA emisora, vigencia, uso de
	// clave y SAN URI. NO consulta la base (serial vigente): eso lo hace la app.
	VerifyAgentCert(der []byte, now time.Time) (AgentIdentity, error)
	// ChainPEM es la cadena (emisora + raíz) que recibe el agente.
	ChainPEM() []byte
}

// Store es el acceso a Postgres. Las búsquedas previas al tenant usan
// funciones SECURITY DEFINER que devuelven solo ids; todo lo demás corre en
// WithTenant, con app.tenant_id fijado dentro de la transacción.
type Store interface {
	Ping(ctx context.Context) error

	LookupUserByEmail(ctx context.Context, email string) (tenantID, userID string, err error)
	LookupSession(ctx context.Context, tokenHash []byte) (tenantID, sessionID string, err error)
	LookupEnrollmentToken(ctx context.Context, tokenHash []byte) (tenantID, tokenID string, err error)
	TenantIDs(ctx context.Context) ([]string, error)
	PlatformTenantID(ctx context.Context) (string, error)
	SilentHosts(ctx context.Context, cutoff time.Time) ([]domain.TenantRef, error)
	EnsurePartitions(ctx context.Context, from time.Time, monthsAhead int) (int, error)
	DropPartitionsBefore(ctx context.Context, cutoff time.Time) (int, error)

	WithTenant(ctx context.Context, tenantID string, fn func(ctx context.Context, tx TenantTx) error) error
}

// IncidentFilter filtra el listado de incidentes.
type IncidentFilter struct {
	Status domain.IncidentStatus
	HostID string
	Limit  int
}

// TenantTx son las operaciones dentro de la transacción de un tenant (RLS).
type TenantTx interface {
	// Savepoint corre fn en un subtransacción: si fn falla, se deshace solo
	// lo de fn y la transacción sigue viva.
	Savepoint(ctx context.Context, fn func(ctx context.Context) error) error

	// Tenants
	CreateTenant(ctx context.Context, t domain.Tenant) error
	GetTenant(ctx context.Context) (domain.Tenant, error)
	LockTenant(ctx context.Context) (domain.Tenant, error) // SELECT ... FOR UPDATE
	SetEnvelopeSeq(ctx context.Context, seq int64) error
	SetTenantMode(ctx context.Context, mode string, autoResponse bool) error

	// Usuarios
	CreateUser(ctx context.Context, u domain.User) error
	GetUser(ctx context.Context, id string) (domain.User, error)
	ListUsers(ctx context.Context) ([]domain.User, error)
	UpdateUserRoleDisabled(ctx context.Context, id string, role domain.Role, disabled bool) error
	CountActiveOwners(ctx context.Context) (int, error)
	RecordLoginFailure(ctx context.Context, id string, now time.Time, maxFailures int, lockFor time.Duration) (locked bool, err error)
	RecordLoginSuccess(ctx context.Context, id string, now time.Time) error
	SetTOTPPending(ctx context.Context, id, sealed string) error
	ConfirmTOTP(ctx context.Context, id, sealed string, step int64) error
	SetTOTPLastStep(ctx context.Context, id string, step int64) error
	ResetTOTP(ctx context.Context, id string) error
	Unlock(ctx context.Context, id string) error

	// Sesiones
	CreateSession(ctx context.Context, s domain.Session) error
	GetSession(ctx context.Context, id string) (domain.Session, error)
	TouchSession(ctx context.Context, id string, now time.Time) error
	DeleteSession(ctx context.Context, id string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error)

	// Tokens de enrolamiento
	CreateEnrollmentToken(ctx context.Context, t domain.EnrollmentToken) error
	ListEnrollmentTokens(ctx context.Context, limit int) ([]domain.EnrollmentToken, error)
	ConsumeEnrollmentToken(ctx context.Context, id string, now time.Time) (bool, error)
	SetTokenHost(ctx context.Context, id, hostID string) error
	DeleteExpiredTokens(ctx context.Context, now time.Time) (int64, error)

	// Hosts
	CreateHost(ctx context.Context, h domain.Host) error
	GetHost(ctx context.Context, id string) (domain.Host, error)
	LockHost(ctx context.Context, id string) (domain.Host, error)
	ListHosts(ctx context.Context) ([]domain.Host, error)
	UpdateHeartbeat(ctx context.Context, id string, hb domain.HeartbeatUpdate) (wasLost bool, err error)
	SetHostProtected(ctx context.Context, id string, protected bool) error
	ProtectedHostIDs(ctx context.Context) ([]string, error)
	RotateCertSerial(ctx context.Context, id, newSerial string, notAfter time.Time, prevSerial string) error
	ClearPrevCertSerial(ctx context.Context, id string) error
	MarkHeartbeatLost(ctx context.Context, id string, cutoff, now time.Time) (bool, error)
	CountPendingCommands(ctx context.Context, hostID string) (int, error)

	// Claves de firma
	InsertTenantKey(ctx context.Context, k domain.TenantKey) error
	ActiveTenantKey(ctx context.Context) (domain.TenantKey, error)
	TenantKeys(ctx context.Context) ([]domain.TenantKey, error)

	// Política
	LatestPolicy(ctx context.Context) (domain.PolicyRecord, error) // ErrNotFound si no hay
	InsertPolicy(ctx context.Context, p domain.PolicyRecord) error
	CountHostsApplied(ctx context.Context, version int64) (total, applied int, err error)

	// Allowlist
	ListAllowlist(ctx context.Context) ([]domain.AllowlistRecord, error)
	InsertAllowlist(ctx context.Context, e domain.AllowlistRecord) error
	DeleteAllowlist(ctx context.Context, id string) (bool, error)

	// Ingesta
	InsertEventID(ctx context.Context, eventID, hostID string, now time.Time) (bool, error)
	InsertSignal(ctx context.Context, s domain.SignalRecord, now time.Time) error
	LinkRecentSignals(ctx context.Context, incidentID, hostID string, since time.Time) (int64, error)
	InsertDecision(ctx context.Context, d domain.DecisionRecord, now time.Time) error
	InsertAgentAudit(ctx context.Context, a domain.AgentAuditRecord, now time.Time) error
	ListSignals(ctx context.Context, hostID, incidentID string, since time.Time, limit int) ([]domain.SignalRecord, error)
	ListDecisions(ctx context.Context, hostID, incidentID string, since time.Time, limit int) ([]domain.DecisionRecord, error)
	DeleteOldEventIDs(ctx context.Context, before time.Time) (int64, error)

	// Incidentes
	ActiveIncidentForHost(ctx context.Context, hostID string) (domain.Incident, error)
	CreateIncident(ctx context.Context, inc domain.Incident) error
	UpdateIncident(ctx context.Context, inc domain.Incident) error
	GetIncident(ctx context.Context, id string) (domain.Incident, error)
	ListIncidents(ctx context.Context, f IncidentFilter) ([]domain.Incident, error)
	AddIncidentEvent(ctx context.Context, e domain.IncidentEvent) error
	ListIncidentEvents(ctx context.Context, incidentID string) ([]domain.IncidentEvent, error)

	// Alertas
	CreateAlert(ctx context.Context, a domain.Alert) error
	ListAlerts(ctx context.Context, limit int) ([]domain.Alert, error)
	AckAlert(ctx context.Context, id, userID string, now time.Time) (bool, error)

	// Auditoría
	AppendAudit(ctx context.Context, e domain.AuditEntry) (domain.AuditEntry, error)
	ListAudit(ctx context.Context, limit int) ([]domain.AuditEntry, error)
	AuditChain(ctx context.Context) ([]domain.AuditEntry, error)

	// Tablero
	Dashboard(ctx context.Context, onlineSince time.Time) (domain.Dashboard, error)
}
