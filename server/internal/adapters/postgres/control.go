package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/domain"
)

// ControlStore backs the heartbeat and policy endpoints and the worker's
// heartbeat sweep. It implements app.ControlStore and app.HeartbeatSweeper.
type ControlStore struct{ DB *sql.DB }

var (
	_ app.ControlStore     = (*ControlStore)(nil)
	_ app.HeartbeatSweeper = (*ControlStore)(nil)
)

// RecordHeartbeat marks the host seen, stores the policy version it applied
// and clears "sin contacto". A host of another tenant is invisible (RLS).
func (s *ControlStore) RecordHeartbeat(ctx context.Context, tenant, agent string, hb contracts.Heartbeat, at time.Time) error {
	return WithTenantTx(ctx, s.DB, tenant, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE hosts SET last_seen_at = $2, policy_version_applied = $3, contact_lost_at = NULL WHERE id = $1`,
			agent, at, hb.PolicyVersion)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return domain.ErrNotFound
		}
		return nil
	})
}

// CurrentPolicy returns the newest signed policy of the tenant. Unsigned
// versions are never current. killswitch_epoch comes from the policy body
// (a malformed value counts as 0) until the kill switch table exists.
func (s *ControlStore) CurrentPolicy(ctx context.Context, tenant string) (app.PolicyState, error) {
	var st app.PolicyState
	err := WithTenantTx(ctx, s.DB, tenant, func(tx *Tx) error {
		return tx.QueryRowContext(ctx, `
SELECT version, signature,
       CASE WHEN body->>'killswitch_epoch' ~ '^[0-9]{1,18}$' THEN (body->>'killswitch_epoch')::bigint ELSE 0 END
FROM policies WHERE signature IS NOT NULL ORDER BY version DESC LIMIT 1`).Scan(&st.Version, &st.Envelope, &st.KillswitchEpoch)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return app.PolicyState{}, nil
	}
	return st, err
}

// SweepLostHeartbeats marks "sin contacto" every host last seen before cutoff
// and records one server-side heartbeat_lost signal per host. The UPDATE only
// takes hosts not yet marked, so concurrent sweeps raise each outage once.
// Hosts never seen are not lost: they have not connected yet.
func (s *ControlStore) SweepLostHeartbeats(ctx context.Context, tenant string, cutoff, now time.Time) (int, error) {
	n := 0
	err := WithTenantTx(ctx, s.DB, tenant, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `
WITH lost AS (
  UPDATE hosts SET contact_lost_at = $2
  WHERE last_seen_at < $1 AND contact_lost_at IS NULL
  RETURNING id, tenant_id, last_seen_at
)
INSERT INTO signals (tenant_id, host_id, ts, kind, body)
SELECT tenant_id, id, $2, 'heartbeat_lost', jsonb_build_object('source', 'server', 'last_seen_at', last_seen_at)
FROM lost`, cutoff, now)
		if err != nil {
			return err
		}
		c, _ := res.RowsAffected()
		n = int(c)
		return nil
	})
	return n, err
}
