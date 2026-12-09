//go:build integration

package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/testutil"
)

func sigEvent(agent string, ids ...string) contracts.AgentEvent {
	ts := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	var sigs []contracts.Signal
	for _, id := range ids {
		path := `C:\Users\u\canary.docx`
		sigs = append(sigs, contracts.Signal{Id: id, Ts: ts, Kind: "canary_touch", Weight: 40, Path: &path})
	}
	return contracts.AgentEvent{Id: ids[0], Type: contracts.AgentEventTypeSignal, Ts: ts, AgentId: agent, Signals: &sigs}
}

func count(t *testing.T, db *sql.DB, tenant, query string) int {
	t.Helper()
	var n int
	err := postgres.WithTenantTx(context.Background(), db, tenant, func(tx *postgres.Tx) error {
		return tx.QueryRowContext(context.Background(), query).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEventStoreSavesSignalsIdempotently(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")
	st := &postgres.EventStore{DB: appdb}
	const s1, s2 = "6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d", "7f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d"

	n, err := st.SaveEvent(ctx, a.id, a.host, sigEvent(a.host, s1, s2))
	if err != nil || n != 2 {
		t.Fatalf("first delivery: n=%d err=%v, want 2 new rows", n, err)
	}
	n, err = st.SaveEvent(ctx, a.id, a.host, sigEvent(a.host, s1, s2))
	if err != nil || n != 0 {
		t.Fatalf("redelivery: n=%d err=%v, want 0 new rows", n, err)
	}
	if got := count(t, appdb, a.id, `SELECT count(*) FROM signals`); got != 2 {
		t.Errorf("signals = %d after a redelivery, want 2", got)
	}
	var kind, hostID string
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT kind, host_id::text FROM signals LIMIT 1`).Scan(&kind, &hostID)
	})
	if err != nil || kind != "canary_touch" || hostID != a.host {
		t.Errorf("stored kind=%q host=%q err=%v", kind, hostID, err)
	}
}

func TestEventStoreSavesDecisions(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")
	st := &postgres.EventStore{DB: appdb}
	ts := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	would := true
	ev := contracts.AgentEvent{
		Id: "6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d", Type: contracts.AgentEventTypeDecision, Ts: ts, AgentId: a.host,
		Decision: &contracts.Decision{Id: "8f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d", Level: contracts.LevelHigh, Mode: contracts.Shadow, Score: 72.5, Ts: ts, WouldAct: &would},
	}
	for i, want := range []int{1, 0} {
		n, err := st.SaveEvent(ctx, a.id, a.host, ev)
		if err != nil || n != want {
			t.Fatalf("delivery %d: n=%d err=%v, want %d", i+1, n, err, want)
		}
	}
	var verdict string
	var score float64
	err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT verdict, score::float8 FROM decisions`).Scan(&verdict, &score)
	})
	if err != nil || verdict != "high" || score != 72.5 {
		t.Errorf("decision verdict=%q score=%v err=%v", verdict, score, err)
	}
}

func TestEventStoreNeverWritesAcrossTenants(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a, b := newTenant(t, owner, "a"), newTenant(t, owner, "b")
	st := &postgres.EventStore{DB: appdb}
	const s1 = "6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d"

	// B's agent id arriving through A's credential is not a host of A.
	if _, err := st.SaveEvent(ctx, a.id, b.host, sigEvent(b.host, s1)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("foreign agent: err = %v, want ErrNotFound", err)
	}
	if _, err := st.SaveEvent(ctx, a.id, "99999999-9999-4999-8999-999999999999", sigEvent(a.host, s1)); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown agent: err = %v, want ErrNotFound", err)
	}
	for _, tenant := range []string{a.id, b.id} {
		if got := count(t, appdb, tenant, `SELECT count(*) FROM signals`); got != 0 {
			t.Errorf("tenant %s has %d signals, want 0", tenant, got)
		}
	}
	// The same event id from two tenants lands as two independent rows.
	for _, f := range []tenantFixture{a, b} {
		if n, err := st.SaveEvent(ctx, f.id, f.host, sigEvent(f.host, s1)); err != nil || n != 1 {
			t.Fatalf("tenant %s: n=%d err=%v", f.id, n, err)
		}
	}
}

func TestEventStoreAuditsAndDeadLetters(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")
	st := &postgres.EventStore{DB: appdb}

	err := st.AuditRejection(ctx, a.id, domain.ActionIngestMismatch, "evt."+a.host+".signal", map[string]any{"claimed": "x"})
	if err != nil {
		t.Fatal(err)
	}
	d := domain.DeadLetter{Subject: "evt." + a.host + ".signal", MsgID: "m1", Deliveries: 10, Cause: "db down", Payload: []byte(`{"id":"x"}`)}
	if err := st.DeadLetter(ctx, a.id, d); err != nil {
		t.Fatal(err)
	}
	var cause string
	var payload []byte
	var deliveries int
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT cause, payload, deliveries FROM ingest_dead_letters`).Scan(&cause, &payload, &deliveries)
	})
	if err != nil || cause != "db down" || string(payload) != `{"id":"x"}` || deliveries != 10 {
		t.Errorf("dead letter cause=%q payload=%q deliveries=%d err=%v", cause, payload, deliveries, err)
	}
	var actions []string
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT action FROM audit_log ORDER BY seq`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			actions = append(actions, s)
		}
		return rows.Err()
	})
	if err != nil || len(actions) != 2 || actions[0] != domain.ActionIngestMismatch || actions[1] != domain.ActionIngestDeadLetter {
		t.Fatalf("audit actions = %v err=%v", actions, err)
	}
	var res postgres.ChainResult
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		var e error
		res, e = postgres.Auditor{}.VerifyChain(ctx, tx, a.id)
		return e
	})
	if err != nil || !res.OK || res.Entries != 2 {
		t.Errorf("chain = %+v err=%v", res, err)
	}
}
