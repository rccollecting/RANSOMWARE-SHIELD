package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// StatusFileName es el estado que el servicio escribe cada pocos segundos
// para `shield-agent status` (la base bbolt queda bloqueada por el servicio).
const StatusFileName = "status.json"

// StatusSnapshot es lo que muestra `shield-agent status`.
type StatusSnapshot struct {
	UpdatedAt          time.Time              `json:"updated_at"`
	AgentVersion       string                 `json:"agent_version"`
	AgentID            string                 `json:"agent_id"`
	TenantID           string                 `json:"tenant_id"`
	Hostname           string                 `json:"hostname"`
	AgentsURL          string                 `json:"agents_url"`
	ModeEffective      shieldv1.Mode          `json:"mode_effective"`
	PolicyVersion      int64                  `json:"policy_version"`
	PolicySeq          int64                  `json:"policy_seq"`
	PolicyDefault      bool                   `json:"policy_default"`
	Score              int                    `json:"score"`
	Level              shieldv1.Level         `json:"level"`
	MaxScore24h        int                    `json:"max_score_24h"`
	MaxScoreAt         time.Time              `json:"max_score_at,omitzero"`
	Contributors       []shieldv1.Contributor `json:"contributors,omitempty"`
	LastHeartbeat      time.Time              `json:"last_heartbeat,omitzero"`
	LastHeartbeatError string                 `json:"last_heartbeat_error,omitempty"`
	ClockOffset        string                 `json:"clock_offset"`
	OutboxPending      int                    `json:"outbox_pending"`
	Sensors            map[string]string      `json:"sensors"`
	SkippedCanaries    []string               `json:"skipped_canary_locations,omitempty"`
	CertNotAfter       time.Time              `json:"cert_not_after,omitzero"`
	CertRenewAt        time.Time              `json:"cert_renew_at,omitzero"`
}

// WriteStatusFile escribe el estado de forma atómica (temporal + rename).
func WriteStatusFile(dir string, s StatusSnapshot) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "status-*.tmp")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, StatusFileName))
}

// ReadStatusFile lee el estado que dejó el servicio.
func ReadStatusFile(dir string) (StatusSnapshot, error) {
	var s StatusSnapshot
	raw, err := os.ReadFile(filepath.Join(dir, StatusFileName))
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(raw, &s)
	return s, err
}
