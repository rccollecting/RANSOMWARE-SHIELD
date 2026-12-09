package shieldv1

import "time"

// EnrollRequest es el cuerpo de POST /api/v1/agent/enroll (token de un solo uso).
// La clave privada se genera en el host y nunca sale: viaja solo el CSR.
type EnrollRequest struct {
	Token        string `json:"token"`
	CSRPEM       string `json:"csr_pem"`
	Hostname     string `json:"hostname"`
	OSVersion    string `json:"os_version"`
	AgentVersion string `json:"agent_version"`
	MachineID    string `json:"machine_id"`
}

// EnrollResponse devuelve la identidad del agente y todo lo necesario para
// operar sin volver a enrolar.
type EnrollResponse struct {
	AgentID          string         `json:"agent_id"`
	TenantID         string         `json:"tenant_id"`
	CertPEM          string         `json:"cert_pem"`
	CAChainPEM       string         `json:"ca_chain_pem"`
	AgentsURL        string         `json:"agents_url"`
	ServerIPs        []string       `json:"server_ips"`
	TenantKeys       []TenantKey    `json:"tenant_keys"`
	Policy           SignedEnvelope `json:"policy"`
	BreakglassSecret string         `json:"breakglass_secret"` // base64, 32 bytes
	HeartbeatSeconds int            `json:"heartbeat_seconds"`
}

// HeartbeatRequest es el cuerpo de POST /v1/agent/heartbeat (mTLS).
type HeartbeatRequest struct {
	AgentVersion           string            `json:"agent_version"`
	Hostname               string            `json:"hostname"`
	OSVersion              string            `json:"os_version"`
	PolicyVersionApplied   int64             `json:"policy_version_applied"`
	PolicySeqApplied       int64             `json:"policy_seq_applied"`
	KillswitchEpochApplied int64             `json:"killswitch_epoch_applied"`
	ModeEffective          Mode              `json:"mode_effective"`
	IsolationState         string            `json:"isolation_state"`
	Score                  int               `json:"score"`
	Level                  Level             `json:"level"`
	MaxScore24h            int               `json:"max_score_24h"`
	Sensors                map[string]string `json:"sensors"`
	SkippedCanaryLocations []string          `json:"skipped_canary_locations"`
	OutboxPending          int               `json:"outbox_pending"`
}

// HeartbeatResponse le dice al agente si hay algo nuevo para pedir.
type HeartbeatResponse struct {
	ServerTime       time.Time `json:"server_time"`
	PolicyVersion    int64     `json:"policy_version"`
	PolicySeq        int64     `json:"policy_seq"`
	KillswitchEpoch  int64     `json:"killswitch_epoch"`
	PendingCmds      int       `json:"pending_cmds"`
	ServerIPs        []string  `json:"server_ips"`
	HeartbeatSeconds int       `json:"heartbeat_seconds"`
}

// CertRenewRequest es el cuerpo de POST /v1/agent/cert/renew (mTLS).
type CertRenewRequest struct {
	CSRPEM string `json:"csr_pem"`
}

// CertRenewResponse devuelve el certificado nuevo.
type CertRenewResponse struct {
	CertPEM    string `json:"cert_pem"`
	CAChainPEM string `json:"ca_chain_pem"`
}

// AgentURIPrefix es el prefijo del SAN URI del certificado de agente:
// urn:shield:tenant:<tenant>:agent:<agent>.
const AgentURIPrefix = "urn:shield:tenant:"

// IsolationState del agente (E2; en E1 siempre "none").
const (
	IsolationNone      = "none"
	IsolationSMBCut    = "smb_cut"
	IsolationIsolated  = "isolated"
	IsolationReleasing = "releasing"
)

// ErrorBody es el formato de error de toda la API.
type ErrorBody struct {
	Error   string `json:"error"`
	Code    string `json:"code"`
	Details any    `json:"details,omitempty"`
}
