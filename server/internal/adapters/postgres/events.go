package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/domain"
)

// EventStore persists agent events, audit entries and dead letters of the
// ingest. It implements app.IngestStore.
type EventStore struct {
	DB      *sql.DB
	Auditor Auditor
}

// SaveEvent stores the signals or decision of ev under tenant and agent, which
// come from the credential. Row keys are derived from them and the agent's
// ids, so a redelivery inserts nothing. It returns domain.ErrNotFound when the
// agent is not a host of the tenant.
func (s *EventStore) SaveEvent(ctx context.Context, tenant, agent string, ev contracts.AgentEvent) (int, error) {
	inserted := 0
	err := WithTenantTx(ctx, s.DB, tenant, func(tx *Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM hosts WHERE id = $1`, agent).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		if err != nil {
			return err
		}
		switch {
		case ev.Signals != nil:
			for _, sg := range *ev.Signals {
				body, err := json.Marshal(map[string]any{
					"weight": sg.Weight, "path": sg.Path, "pid": sg.Pid, "process_path": sg.ProcessPath, "details": sg.Details,
				})
				if err != nil {
					return err
				}
				res, err := tx.ExecContext(ctx,
					`INSERT INTO signals (id, tenant_id, host_id, ts, kind, body) VALUES ($1, $2, $3, $4, $5, $6::jsonb)
ON CONFLICT (id, ts) DO NOTHING`,
					domain.EventRowID(tenant, agent, sg.Id), tenant, agent, sg.Ts, sg.Kind, body)
				if err != nil {
					return err
				}
				n, _ := res.RowsAffected()
				inserted += int(n)
			}
		case ev.Decision != nil:
			d := ev.Decision
			body, err := json.Marshal(map[string]any{
				"mode": d.Mode, "previous_level": d.PreviousLevel, "actions": d.Actions,
				"contributors": d.Contributors, "would_act": d.WouldAct,
			})
			if err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx,
				`INSERT INTO decisions (id, tenant_id, host_id, ts, score, verdict, body) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
ON CONFLICT (id, ts) DO NOTHING`,
				domain.EventRowID(tenant, agent, d.Id), tenant, agent, d.Ts, d.Score, string(d.Level), body)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			inserted += int(n)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return inserted, nil
}

// AuditRejection appends an audit entry of the tenant whose credential sent a
// rejected message.
func (s *EventStore) AuditRejection(ctx context.Context, tenant, action, target string, payload map[string]any) error {
	return WithTenantTx(ctx, s.DB, tenant, func(tx *Tx) error {
		return s.Auditor.Append(ctx, tx, Entry{TenantID: tenant, Action: action, Target: target, Payload: payload})
	})
}

// DeadLetter stores a message the ingest gave up on and audits it in the same
// transaction.
func (s *EventStore) DeadLetter(ctx context.Context, tenant string, d domain.DeadLetter) error {
	return WithTenantTx(ctx, s.DB, tenant, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO ingest_dead_letters (tenant_id, subject, msg_id, deliveries, cause, payload) VALUES ($1, $2, $3, $4, $5, $6)`,
			tenant, d.Subject, nullable(d.MsgID), d.Deliveries, d.Cause, d.Payload)
		if err != nil {
			return fmt.Errorf("dead letter insert: %w", err)
		}
		return s.Auditor.Append(ctx, tx, Entry{
			TenantID: tenant, Action: domain.ActionIngestDeadLetter, Target: d.Subject,
			Payload: map[string]any{"msg_id": d.MsgID, "deliveries": d.Deliveries, "cause": d.Cause},
		})
	})
}
