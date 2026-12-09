package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

const incidentCols = `i.id, i.tenant_id, i.host_id, h.hostname, i.status, i.level, i.max_score, i.title, i.shadow,
	i.would_have, i.opened_at, i.updated_at, i.closed_at`

func scanIncident(r pgx.Row) (domain.Incident, error) {
	var inc domain.Incident
	var status, level string
	var would []byte
	err := r.Scan(&inc.ID, &inc.TenantID, &inc.HostID, &inc.Hostname, &status, &level, &inc.MaxScore, &inc.Title,
		&inc.Shadow, &would, &inc.OpenedAt, &inc.UpdatedAt, &inc.ClosedAt)
	if err != nil {
		return inc, mapErr(err)
	}
	inc.Status = domain.IncidentStatus(status)
	inc.Level = shieldv1.Level(level)
	inc.WouldHave = []shieldv1.Action{}
	_ = json.Unmarshal(would, &inc.WouldHave)
	return inc, nil
}

func (t *tenantTx) ActiveIncidentForHost(ctx context.Context, hostID string) (domain.Incident, error) {
	return scanIncident(t.tx.QueryRow(ctx, "SELECT "+incidentCols+` FROM incidents i JOIN hosts h ON h.id = i.host_id
		WHERE i.host_id = $1 AND i.status IN ('open', 'awaiting_approval', 'contained')
		ORDER BY i.opened_at DESC LIMIT 1 FOR UPDATE OF i`, hostID))
}

func (t *tenantTx) CreateIncident(ctx context.Context, inc domain.Incident) error {
	would, err := json.Marshal(nonNilActions(inc.WouldHave))
	if err != nil {
		return err
	}
	_, err = t.tx.Exec(ctx, `INSERT INTO incidents (id, tenant_id, host_id, status, level, max_score, title, shadow,
			would_have, opened_at, updated_at, closed_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		inc.ID, t.tenantID, inc.HostID, string(inc.Status), string(inc.Level), inc.MaxScore, inc.Title, inc.Shadow,
		would, inc.OpenedAt, inc.UpdatedAt, inc.ClosedAt)
	return mapErr(err)
}

func (t *tenantTx) UpdateIncident(ctx context.Context, inc domain.Incident) error {
	would, err := json.Marshal(nonNilActions(inc.WouldHave))
	if err != nil {
		return err
	}
	tag, err := t.tx.Exec(ctx, `UPDATE incidents SET status = $2, level = $3, max_score = $4, title = $5, shadow = $6,
			would_have = $7, updated_at = $8, closed_at = $9
		WHERE id = $1`,
		inc.ID, string(inc.Status), string(inc.Level), inc.MaxScore, inc.Title, inc.Shadow, would, inc.UpdatedAt, inc.ClosedAt)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (t *tenantTx) GetIncident(ctx context.Context, id string) (domain.Incident, error) {
	return scanIncident(t.tx.QueryRow(ctx, "SELECT "+incidentCols+` FROM incidents i JOIN hosts h ON h.id = i.host_id
		WHERE i.id = $1`, id))
}

func (t *tenantTx) ListIncidents(ctx context.Context, f ports.IncidentFilter) ([]domain.Incident, error) {
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := t.tx.Query(ctx, "SELECT "+incidentCols+` FROM incidents i JOIN hosts h ON h.id = i.host_id
		WHERE ($1 = '' OR i.status = $1) AND ($2::uuid IS NULL OR i.host_id = $2::uuid)
		ORDER BY i.updated_at DESC, i.id LIMIT $3`, string(f.Status), nullStr(f.HostID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Incident
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inc)
	}
	return out, rows.Err()
}

func (t *tenantTx) AddIncidentEvent(ctx context.Context, e domain.IncidentEvent) error {
	var data any
	if len(e.Data) > 0 {
		data = []byte(e.Data)
	}
	_, err := t.tx.Exec(ctx, `INSERT INTO incident_events (id, tenant_id, incident_id, ts, kind, actor_id, actor, message, data)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		e.ID, t.tenantID, e.IncidentID, e.TS, string(e.Kind), nullStr(e.ActorID), nullStr(e.Actor), e.Message, data)
	return mapErr(err)
}

func (t *tenantTx) ListIncidentEvents(ctx context.Context, incidentID string) ([]domain.IncidentEvent, error) {
	rows, err := t.tx.Query(ctx, `SELECT id, incident_id, ts, kind, actor_id, actor, message, data
		FROM incident_events WHERE incident_id = $1 ORDER BY ts, id LIMIT 2000`, incidentID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.IncidentEvent, error) {
		var e domain.IncidentEvent
		var kind string
		var actorID, actor *string
		var data []byte
		err := r.Scan(&e.ID, &e.IncidentID, &e.TS, &kind, &actorID, &actor, &e.Message, &data)
		e.Kind = domain.IncidentEventKind(kind)
		e.ActorID, e.Actor = derefStr(actorID), derefStr(actor)
		e.TenantID = t.tenantID
		if len(data) > 0 {
			e.Data = json.RawMessage(data)
		}
		return e, err
	})
}

// ---------- alertas ----------

func (t *tenantTx) CreateAlert(ctx context.Context, a domain.Alert) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO alerts (id, tenant_id, host_id, ts, kind, message) VALUES ($1, $2, $3, $4, $5, $6)`,
		a.ID, t.tenantID, nullStr(a.HostID), a.TS, string(a.Kind), a.Message)
	return mapErr(err)
}

func (t *tenantTx) ListAlerts(ctx context.Context, limit int) ([]domain.Alert, error) {
	rows, err := t.tx.Query(ctx, `SELECT a.id, a.ts, a.host_id, h.hostname, a.kind, a.message, a.acknowledged
		FROM alerts a LEFT JOIN hosts h ON h.id = a.host_id
		ORDER BY a.acknowledged, a.ts DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.Alert, error) {
		var a domain.Alert
		var host, hostname *string
		var kind string
		err := r.Scan(&a.ID, &a.TS, &host, &hostname, &kind, &a.Message, &a.Acknowledged)
		a.HostID, a.Hostname, a.Kind, a.TenantID = derefStr(host), derefStr(hostname), domain.AlertKind(kind), t.tenantID
		return a, err
	})
}

func (t *tenantTx) AckAlert(ctx context.Context, id, userID string, now time.Time) (bool, error) {
	tag, err := t.tx.Exec(ctx, `UPDATE alerts SET acknowledged = true, acknowledged_by = $2, acknowledged_at = $3
		WHERE id = $1`, id, nullStr(userID), now)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

// ---------- auditoría ----------

// AppendAudit agrega una entrada encadenada. El advisory lock por tenant
// serializa la cadena dentro de la transacción de la acción auditada.
func (t *tenantTx) AppendAudit(ctx context.Context, e domain.AuditEntry) (domain.AuditEntry, error) {
	if _, err := t.tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('shield_audit:' || $1, 0))", t.tenantID); err != nil {
		return e, err
	}
	var prevSeq int64
	var prevHash string
	err := t.tx.QueryRow(ctx, "SELECT seq, hash FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1", t.tenantID).Scan(&prevSeq, &prevHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return e, err
	}
	e.TenantID = t.tenantID
	e.Seal(prevSeq, prevHash)
	err = t.tx.QueryRow(ctx, `INSERT INTO audit_log (tenant_id, seq, ts, actor_id, actor, second_actor_id, action, target,
			source_ip, payload, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id`,
		t.tenantID, e.Seq, e.TS, nullStr(e.ActorID), e.Actor, nullStr(e.SecondActorID), e.Action, e.Target, e.SourceIP,
		string(e.Payload), e.PrevHash, e.Hash).Scan(&e.ID)
	return e, mapErr(err)
}

func scanAudit(r pgx.CollectableRow) (domain.AuditEntry, error) {
	var e domain.AuditEntry
	var actorID, second *string
	var payload string
	err := r.Scan(&e.ID, &e.TenantID, &e.Seq, &e.TS, &actorID, &e.Actor, &second, &e.Action, &e.Target, &e.SourceIP,
		&payload, &e.PrevHash, &e.Hash)
	e.ActorID, e.SecondActorID = derefStr(actorID), derefStr(second)
	e.Payload = []byte(payload)
	e.TS = e.TS.UTC()
	return e, err
}

const auditCols = "id, tenant_id, seq, ts, actor_id, actor, second_actor_id, action, target, source_ip, payload, prev_hash, hash"

func (t *tenantTx) ListAudit(ctx context.Context, limit int) ([]domain.AuditEntry, error) {
	rows, err := t.tx.Query(ctx, "SELECT "+auditCols+" FROM audit_log ORDER BY seq DESC LIMIT $1", limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAudit)
}

func (t *tenantTx) AuditChain(ctx context.Context) ([]domain.AuditEntry, error) {
	rows, err := t.tx.Query(ctx, "SELECT "+auditCols+" FROM audit_log ORDER BY seq ASC")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAudit)
}

// ---------- tablero ----------

func (t *tenantTx) Dashboard(ctx context.Context, onlineSince time.Time) (domain.Dashboard, error) {
	d := domain.Dashboard{HostsByLevel: map[string]int{"none": 0, "medium": 0, "high": 0, "critical": 0}}
	err := t.tx.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM hosts WHERE revoked_at IS NULL),
			(SELECT count(*) FROM hosts WHERE revoked_at IS NULL AND last_seen_at >= $1),
			(SELECT count(*) FROM incidents WHERE status IN ('open', 'awaiting_approval', 'contained')),
			(SELECT count(*) FROM alerts WHERE NOT acknowledged),
			(SELECT coalesce(max(version), 0) FROM policies)`, onlineSince).
		Scan(&d.HostsTotal, &d.HostsOnline, &d.IncidentsOpen, &d.AlertsOpen, &d.PolicyVersion)
	if err != nil {
		return d, err
	}
	rows, err := t.tx.Query(ctx, "SELECT level, count(*) FROM hosts WHERE revoked_at IS NULL GROUP BY level")
	if err != nil {
		return d, err
	}
	defer rows.Close()
	for rows.Next() {
		var lvl string
		var n int
		if err := rows.Scan(&lvl, &n); err != nil {
			return d, err
		}
		d.HostsByLevel[lvl] = n
	}
	return d, rows.Err()
}
