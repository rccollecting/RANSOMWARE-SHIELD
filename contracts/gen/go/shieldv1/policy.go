package shieldv1

import "time"

// Thresholds son los umbrales de nivel del score (0 a 100).
type Thresholds struct {
	High     int `json:"high"`
	Critical int `json:"critical"`
}

// Weight es el peso de un tipo de señal. P = Severity × Confidence.
// Cap es el tope del tipo (regla de corroboración, design §4.3).
type Weight struct {
	Severity   float64 `json:"severity"`
	Confidence float64 `json:"confidence"`
	Cap        float64 `json:"cap"`
}

// P devuelve severidad × confianza.
func (w Weight) P() float64 { return w.Severity * w.Confidence }

// Decay define el decaimiento exponencial y la ventana del score.
type Decay struct {
	HalfLifeSeconds int `json:"half_life_seconds"`
	WindowSeconds   int `json:"window_seconds"`
}

// AllowlistKind es el criterio de una entrada de allowlist.
type AllowlistKind string

const (
	AllowSHA256 AllowlistKind = "sha256"
	AllowSigner AllowlistKind = "signer"
)

// AllowlistEntry permite un proceso por SHA-256, o por firmante Authenticode
// verificado + prefijo de ruta. La ruta sola nunca alcanza (design §4.3).
type AllowlistEntry struct {
	ID         string        `json:"id"`
	Kind       AllowlistKind `json:"kind"`
	SHA256     string        `json:"sha256,omitempty"`
	Signer     string        `json:"signer,omitempty"`
	PathPrefix string        `json:"path_prefix,omitempty"`
	HostID     string        `json:"host_id,omitempty"` // vacío = todo el tenant
	Reason     string        `json:"reason"`
	ExpiresAt  *time.Time    `json:"expires_at,omitempty"`
}

// Ubicaciones simbólicas de canarios.
const (
	CanaryDocuments   = "documents"
	CanaryDesktop     = "desktop"
	CanaryPictures    = "pictures"
	CanaryProfileRoot = "profile_root"
	CanaryVolumeRoots = "volume_roots"
	CanaryShareRoots  = "share_roots"
)

// AllCanaryLocations lista las ubicaciones válidas.
var AllCanaryLocations = []string{
	CanaryDocuments, CanaryDesktop, CanaryPictures,
	CanaryProfileRoot, CanaryVolumeRoots, CanaryShareRoots,
}

// CanaryPolicy configura los señuelos.
type CanaryPolicy struct {
	Enabled    bool     `json:"enabled"`
	Locations  []string `json:"locations"`
	RotateDays int      `json:"rotate_days"`
}

// ResponsePolicy controla la respuesta automática (E2; en E1 siempre false).
type ResponsePolicy struct {
	AutoEnabled bool `json:"auto_enabled"`
}

// HostOverrides son ajustes por host dentro de la política del tenant.
type HostOverrides struct {
	Protected []string `json:"protected"` // agent ids marcados `protegido`
}

// PolicyChange es informativo: quién pidió y aprobó la versión.
type PolicyChange struct {
	RequestedBy string `json:"requested_by,omitempty"`
	ApprovedBy  string `json:"approved_by,omitempty"`
	Summary     string `json:"summary,omitempty"`
}

// Policy v1 (design §4.6). Viaja firmada dentro de un SignedEnvelope.
type Policy struct {
	Version          int64             `json:"version"`
	Mode             Mode              `json:"mode"`
	Response         ResponsePolicy    `json:"response"`
	Thresholds       Thresholds        `json:"thresholds"`
	Weights          map[string]Weight `json:"weights"`
	Decay            Decay             `json:"decay"`
	Allowlist        []AllowlistEntry  `json:"allowlist"`
	Canaries         CanaryPolicy      `json:"canaries"`
	HostOverrides    HostOverrides     `json:"host_overrides"`
	ServerIPs        []string          `json:"server_ips"`
	MgmtIPs          []string          `json:"mgmt_ips"`
	HeartbeatSeconds int               `json:"heartbeat_seconds"`
	KillswitchEpoch  int64             `json:"killswitch_epoch"`
	Change           *PolicyChange     `json:"change,omitempty"`
}

// WeightKey arma la clave de peso de una señal. Algunas señales tienen
// variante (por ejemplo defender_detection:other o defender_cfa_block:audit).
func WeightKey(t SignalType, variant string) string {
	if variant == "" {
		return string(t)
	}
	return string(t) + ":" + variant
}

// IsProtected informa si el agente está marcado `protegido` en la política.
func (p Policy) IsProtected(agentID string) bool {
	for _, id := range p.HostOverrides.Protected {
		if id == agentID {
			return true
		}
	}
	return false
}

// DefaultPolicy devuelve la política inicial (design §4.3): sombra,
// auto-respuesta apagada y pesos por defecto. Se embebe en el agente para
// arrancar sin política válida, y el servidor la usa como versión 1.
func DefaultPolicy() Policy {
	return Policy{
		Version:    1,
		Mode:       ModeShadow,
		Response:   ResponsePolicy{AutoEnabled: false},
		Thresholds: Thresholds{High: 70, Critical: 90},
		Weights: map[string]Weight{
			string(SigCanaryModified):                       {Severity: 1.0, Confidence: 1.0, Cap: 1.0},
			string(SigCanaryShareRemote):                    {Severity: 0.9, Confidence: 0.8, Cap: 0.80},
			string(SigShadowCopyDeleteCmd):                  {Severity: 0.9, Confidence: 0.8, Cap: 0.80},
			string(SigBackupCatalogDeleteCmd):               {Severity: 0.9, Confidence: 0.8, Cap: 0.80},
			string(SigBcdeditRecoveryDisabled):              {Severity: 0.8, Confidence: 0.8, Cap: 0.70},
			string(SigShadowCopyCountDrop):                  {Severity: 0.8, Confidence: 0.7, Cap: 0.70},
			string(SigExtensionChangeBurst):                 {Severity: 0.9, Confidence: 0.7, Cap: 0.80},
			string(SigMassFileModification):                {Severity: 0.8, Confidence: 0.6, Cap: 0.75},
			string(SigRansomNoteCreated):                    {Severity: 0.8, Confidence: 0.7, Cap: 0.70},
			string(SigDefenderDetection):                    {Severity: 0.9, Confidence: 0.8, Cap: 0.80},
			WeightKey(SigDefenderDetection, "other"):        {Severity: 0.5, Confidence: 0.7, Cap: 0.80},
			string(SigDefenderCFABlock):                     {Severity: 0.7, Confidence: 0.6, Cap: 0.70},
			WeightKey(SigDefenderCFABlock, "audit"):         {Severity: 0.5, Confidence: 0.6, Cap: 0.70},
			string(SigDefenderTamper):                       {Severity: 0.7, Confidence: 0.6, Cap: 0.60},
			string(SigBackupServiceStopped):                 {Severity: 0.6, Confidence: 0.6, Cap: 0.60},
			string(SigAgentTamper):                          {Severity: 0.7, Confidence: 0.7, Cap: 0.60},
			string(SigIntelHashMatch):                       {Severity: 0.9, Confidence: 0.85, Cap: 0.85},
		},
		Decay:            Decay{HalfLifeSeconds: 60, WindowSeconds: 300},
		Allowlist:        []AllowlistEntry{},
		Canaries:         CanaryPolicy{Enabled: true, Locations: append([]string(nil), AllCanaryLocations...), RotateDays: 30},
		HostOverrides:    HostOverrides{Protected: []string{}},
		ServerIPs:        []string{},
		MgmtIPs:          []string{},
		HeartbeatSeconds: 15,
		KillswitchEpoch:  0,
	}
}
