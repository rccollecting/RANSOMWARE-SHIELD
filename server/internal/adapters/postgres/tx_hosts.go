package postgres

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

const hostCols = `id, tenant_id, hostname, os_version, agent_version, machine_id, protected, mode, isolation_state,
	score, level, max_score_24h, sensors, skipped_canary_locations, outbox_pending, policy_version_applied,
	policy_seq_applied, killswitch_epoch_applied, cert_serial, prev_cert_serial, cert_not_after, breakglass_secret_enc,
	enrolled_at, last_seen_at, heartbeat_lost_at, revoked_at`

func scanHost(r pgx.Row) (domain.Host, error) {
	var h domain.Host
	var mode, level string
	var sensors, skipped []byte
	var prev *string
	err := r.Scan(&h.ID, &h.TenantID, &h.Hostname, &h.OSVersion, &h.AgentVersion, &h.MachineID, &h.Protected, &mode,
		&h.IsolationState, &h.Score, &level, &h.MaxScore24h, &sensors, &skipped, &h.OutboxPending, &h.PolicyVersionApplied,
		&h.PolicySeqApplied, &h.KillswitchEpochApplied, &h.CertSerial, &prev, &h.CertNotAfter, &h.BreakglassSecretEnc,
		&h.EnrolledAt, &h.LastSeenAt, &h.HeartbeatLostAt, &h.RevokedAt)
	if err != nil {
		return h, mapErr(err)
	}
	h.Mode = shieldv1.Mode(mode)
	h.Level = shieldv1.Level(level)
	h.PrevCertSerial = derefStr(prev)
	h.Sensors = map[string]string{}
	_ = json.Unmarshal(sensors, &h.Sensors)
	h.SkippedCanaryLocations = []string{}
	_ = json.Unmarshal(skipped, &h.SkippedCanaryLocations)
	if h.Sensors == nil {
		h.Sensors = map[string]string{}
	}
	if h.SkippedCanaryLocations == nil {
		h.SkippedCanaryLocations = []string{}
	}
	return h, nil
}

func (t *tenantTx) CreateHost(ctx context.Context, h domain.Host) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO hosts (id, tenant_id, hostname, os_version, agent_version, machine_id, protected,
			mode, isolation_state, cert_serial, cert_not_after, breakglass_secret_enc, enrolled_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, false, 'shadow', 'none', $7, $8, $9, $10, $10)`,
		h.ID, t.tenantID, h.Hostname, h.OSVersion, h.AgentVersion, h.MachineID, h.CertSerial, h.CertNotAfter,
		h.BreakglassSecretEnc, h.EnrolledAt)
	return mapErr(err)
}

func (t *tenantTx) GetHost(ctx context.Context, id string) (domain.Host, error) {
	return scanHost(t.tx.QueryRow(ctx, "SELECT "+hostCols+" FROM hosts WHERE id = $1", id))
}

// LockHost lee el host con FOR UPDATE: serializa los lotes concurrentes del
// mismo agente (un solo incidente abierto por host sin carreras).
func (t *tenantTx) LockHost(ctx context.Context, id string) (domain.Host, error) {
	return scanHost(t.tx.QueryRow(ctx, "SELECT "+hostCols+" FROM hosts WHERE id = $1 FOR UPDATE", id))
}

func (t *tenantTx) ListHosts(ctx context.Context) ([]domain.Host, error) {
	rows, err := t.tx.Query(ctx, "SELECT "+hostCols+" FROM hosts WHERE revoked_at IS NULL ORDER BY hostname, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (t *tenantTx) UpdateHeartbeat(ctx context.Context, id string, hb domain.HeartbeatUpdate) (bool, error) {
	sensors, err := json.Marshal(nonNilMap(hb.Sensors))
	if err != nil {
		return false, err
	}
	skipped, err := json.Marshal(nonNilSlice(hb.SkippedCanaryLocations))
	if err != nil {
		return false, err
	}
	var wasLost bool
	err = t.tx.QueryRow(ctx, `WITH old AS (SELECT heartbeat_lost_at FROM hosts WHERE id = $1 FOR UPDATE)
		UPDATE hosts h SET agent_version = $2, hostname = $3, os_version = $4, policy_version_applied = $5,
			policy_seq_applied = $6, killswitch_epoch_applied = $7, mode = $8, isolation_state = $9, score = $10,
			level = $11, max_score_24h = $12, sensors = $13, skipped_canary_locations = $14, outbox_pending = $15,
			last_seen_at = $16, heartbeat_lost_at = NULL
		FROM old WHERE h.id = $1
		RETURNING old.heartbeat_lost_at IS NOT NULL`,
		id, hb.AgentVersion, hb.Hostname, hb.OSVersion, hb.PolicyVersionApplied, hb.PolicySeqApplied,
		hb.KillswitchEpochApplied, string(hb.ModeEffective), hb.IsolationState, hb.Score, string(hb.Level),
		hb.MaxScore24h, sensors, skipped, hb.OutboxPending, hb.At).Scan(&wasLost)
	return wasLost, mapErr(err)
}

func (t *tenantTx) SetHostProtected(ctx context.Context, id string, protected bool) error {
	tag, err := t.tx.Exec(ctx, "UPDATE hosts SET protected = $2 WHERE id = $1 AND revoked_at IS NULL", id, protected)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (t *tenantTx) ProtectedHostIDs(ctx context.Context) ([]string, error) {
	rows, err := t.tx.Query(ctx, "SELECT id::text FROM hosts WHERE protected AND revoked_at IS NULL ORDER BY id")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// RotateCertSerial deja vigente el certificado nuevo y conserva como previo
// el que el agente tiene hoy (solo sirve para reintentar la renovación si la
// respuesta se perdió; cualquier otro endpoint lo rechaza).
func (t *tenantTx) RotateCertSerial(ctx context.Context, id, serial string, notAfter time.Time, prevSerial string) error {
	_, err := t.tx.Exec(ctx, `UPDATE hosts SET prev_cert_serial = $4, cert_serial = $2, cert_not_after = $3
		WHERE id = $1`, id, serial, notAfter, nullStr(prevSerial))
	return mapErr(err)
}

func (t *tenantTx) ClearPrevCertSerial(ctx context.Context, id string) error {
	_, err := t.tx.Exec(ctx, "UPDATE hosts SET prev_cert_serial = NULL WHERE id = $1 AND prev_cert_serial IS NOT NULL", id)
	return mapErr(err)
}

func (t *tenantTx) MarkHeartbeatLost(ctx context.Context, id string, cutoff, now time.Time) (bool, error) {
	tag, err := t.tx.Exec(ctx, `UPDATE hosts SET heartbeat_lost_at = $3
		WHERE id = $1 AND heartbeat_lost_at IS NULL AND revoked_at IS NULL AND last_seen_at < $2`, id, cutoff, now)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

func (t *tenantTx) CountPendingCommands(ctx context.Context, hostID string) (int, error) {
	var n int
	err := t.tx.QueryRow(ctx, "SELECT count(*) FROM commands WHERE host_id = $1 AND delivered_at IS NULL", hostID).Scan(&n)
	return n, err
}

// ---------- ingesta ----------

func (t *tenantTx) InsertEventID(ctx context.Context, eventID, hostID string, now time.Time) (bool, error) {
	tag, err := t.tx.Exec(ctx, `INSERT INTO event_ids (tenant_id, id, host_id, received_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id, id) DO NOTHING`, t.tenantID, eventID, hostID, now)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

// LinkRecentSignals asocia al incidente las señales sueltas del host desde
// since (la evidencia que llevó a la decisión que lo abrió).
func (t *tenantTx) LinkRecentSignals(ctx context.Context, incidentID, hostID string, since time.Time) (int64, error) {
	tag, err := t.tx.Exec(ctx, `UPDATE signals SET incident_id = $1
		WHERE host_id = $2 AND incident_id IS NULL AND ts >= $3`, incidentID, hostID, since)
	return tag.RowsAffected(), mapErr(err)
}

func (t *tenantTx) InsertSignal(ctx context.Context, s domain.SignalRecord, now time.Time) error {
	var detail any
	if len(s.Detail) > 0 {
		b, err := json.Marshal(s.Detail)
		if err != nil {
			return err
		}
		detail = b
	}
	var pid any
	if s.PID != 0 {
		pid = int64(s.PID)
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO signals (tenant_id, event_id, host_id, incident_id, signal_id, ts, received_at, type,
			severity, confidence, p, pid, image, image_sha256, signer, path, allowed, detail)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)`,
		t.tenantID, s.EventID, s.HostID, nullStr(s.IncidentID), s.ID, s.TS, now, string(s.Type), s.Severity, s.Confidence,
		s.P, pid, nullStr(s.Image), nullStr(s.ImageSHA256), nullStr(s.Signer), nullStr(s.Path), s.Allowed, detail)
	return mapErr(err)
}

func (t *tenantTx) InsertDecision(ctx context.Context, d domain.DecisionRecord, now time.Time) error {
	contrib, err := json.Marshal(nonNilContrib(d.Contributors))
	if err != nil {
		return err
	}
	actions, err := json.Marshal(nonNilActions(d.Actions))
	if err != nil {
		return err
	}
	var pid any
	if d.AttributedPID != 0 {
		pid = int64(d.AttributedPID)
	}
	_, err = t.tx.Exec(ctx, `INSERT INTO decisions (tenant_id, event_id, host_id, incident_id, decision_id, ts, received_at,
			level, prev_level, score, contributors, mode, protected, actions, attributed_pid, attributed_image, policy_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
		t.tenantID, d.EventID, d.HostID, nullStr(d.IncidentID), d.ID, d.TS, now, string(d.Level), string(d.PrevLevel),
		d.Score, contrib, string(d.Mode), d.Protected, actions, pid, nullStr(d.AttributedImage), d.PolicyVersion)
	return mapErr(err)
}

func (t *tenantTx) InsertAgentAudit(ctx context.Context, a domain.AgentAuditRecord, now time.Time) error {
	var detail any
	if len(a.Entry.Detail) > 0 {
		b, err := json.Marshal(a.Entry.Detail)
		if err != nil {
			return err
		}
		detail = b
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO agent_audit (tenant_id, event_id, host_id, ts, kind, message, detail, received_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		t.tenantID, a.EventID, a.HostID, a.TS, string(a.Entry.Kind), a.Entry.Message, detail, now)
	return mapErr(err)
}

func (t *tenantTx) ListSignals(ctx context.Context, hostID, incidentID string, since time.Time, limit int) ([]domain.SignalRecord, error) {
	q := `SELECT event_id, host_id, incident_id, signal_id, ts, type, severity, confidence, p, pid, image, image_sha256,
		signer, path, allowed, detail FROM signals `
	var rows pgx.Rows
	var err error
	if incidentID != "" {
		rows, err = t.tx.Query(ctx, q+"WHERE incident_id = $1 ORDER BY ts DESC LIMIT $2", incidentID, limit)
	} else {
		rows, err = t.tx.Query(ctx, q+"WHERE host_id = $1 AND ts >= $2 ORDER BY ts DESC LIMIT $3", hostID, since, limit)
	}
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.SignalRecord, error) {
		var s domain.SignalRecord
		var inc, image, sha, signer, path *string
		var typ string
		var pid *int64
		var detail []byte
		err := r.Scan(&s.EventID, &s.HostID, &inc, &s.ID, &s.TS, &typ, &s.Severity, &s.Confidence, &s.P, &pid, &image,
			&sha, &signer, &path, &s.Allowed, &detail)
		s.IncidentID, s.Image, s.ImageSHA256, s.Signer, s.Path = derefStr(inc), derefStr(image), derefStr(sha), derefStr(signer), derefStr(path)
		s.Type = shieldv1.SignalType(typ)
		if pid != nil && *pid > 0 && *pid <= 1<<32-1 {
			s.PID = uint32(*pid) // #nosec G115 -- acotado arriba
		}
		if len(detail) > 0 {
			_ = json.Unmarshal(detail, &s.Detail)
		}
		return s, err
	})
}

func (t *tenantTx) ListDecisions(ctx context.Context, hostID, incidentID string, since time.Time, limit int) ([]domain.DecisionRecord, error) {
	q := `SELECT event_id, host_id, incident_id, decision_id, ts, level, prev_level, score, contributors, mode, protected,
		actions, attributed_pid, attributed_image, policy_version FROM decisions `
	var rows pgx.Rows
	var err error
	if incidentID != "" {
		rows, err = t.tx.Query(ctx, q+"WHERE incident_id = $1 ORDER BY ts DESC LIMIT $2", incidentID, limit)
	} else {
		rows, err = t.tx.Query(ctx, q+"WHERE host_id = $1 AND ts >= $2 ORDER BY ts DESC LIMIT $3", hostID, since, limit)
	}
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.DecisionRecord, error) {
		var d domain.DecisionRecord
		var inc, image *string
		var level, prev, mode string
		var pid *int64
		var contrib, actions []byte
		err := r.Scan(&d.EventID, &d.HostID, &inc, &d.ID, &d.TS, &level, &prev, &d.Score, &contrib, &mode, &d.Protected,
			&actions, &pid, &image, &d.PolicyVersion)
		d.IncidentID, d.AttributedImage = derefStr(inc), derefStr(image)
		d.Level, d.PrevLevel, d.Mode = shieldv1.Level(level), shieldv1.Level(prev), shieldv1.Mode(mode)
		if pid != nil && *pid > 0 && *pid <= 1<<32-1 {
			d.AttributedPID = uint32(*pid) // #nosec G115 -- acotado arriba
		}
		d.Contributors = []shieldv1.Contributor{}
		_ = json.Unmarshal(contrib, &d.Contributors)
		d.Actions = []shieldv1.Action{}
		_ = json.Unmarshal(actions, &d.Actions)
		return d, err
	})
}

func (t *tenantTx) DeleteOldEventIDs(ctx context.Context, before time.Time) (int64, error) {
	tag, err := t.tx.Exec(ctx, "DELETE FROM event_ids WHERE received_at < $1", before)
	return tag.RowsAffected(), mapErr(err)
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nonNilContrib(s []shieldv1.Contributor) []shieldv1.Contributor {
	if s == nil {
		return []shieldv1.Contributor{}
	}
	return s
}

func nonNilActions(s []shieldv1.Action) []shieldv1.Action {
	if s == nil {
		return []shieldv1.Action{}
	}
	return s
}
