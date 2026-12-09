//go:build integration

package postgres_test

import (
	"context"
	"testing"
	"time"

	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/testutil"
)

const actor = "11111111-1111-4111-8111-111111111111"

func TestAuditAppendChainsAndVerifies(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a, b := newTenant(t, owner, "a"), newTenant(t, owner, "b")
	au := postgres.Auditor{Now: func() time.Time { return time.Date(2026, 12, 8, 10, 0, 0, 123456789, time.UTC) }}

	for i := 0; i < 3; i++ {
		err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
			return au.Append(ctx, tx, postgres.Entry{
				TenantID: a.id, ActorID: actor, SecondActorID: actor, Action: "policy.publish", Target: "policy/1",
				SourceIP: "203.0.113.7", Payload: map[string]any{"version": i, "note": "ok"},
			})
		})
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	// Tenant B has an independent chain starting at seq 1.
	err := postgres.WithTenantTx(ctx, appdb, b.id, func(tx *postgres.Tx) error {
		return au.Append(ctx, tx, postgres.Entry{TenantID: b.id, Action: "user.create", Target: "u"})
	})
	if err != nil {
		t.Fatal(err)
	}

	var res postgres.ChainResult
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		var err error
		res, err = au.VerifyChain(ctx, tx, a.id)
		return err
	})
	if err != nil || !res.OK || res.Entries != 3 {
		t.Fatalf("verify A: res=%+v err=%v, want OK with 3 entries", res, err)
	}
	var seqB int
	if err := owner.QueryRowContext(ctx, `SELECT max(seq) FROM audit_log WHERE tenant_id = $1`, b.id).Scan(&seqB); err != nil || seqB != 1 {
		t.Errorf("tenant B max seq = %d (err %v), want 1", seqB, err)
	}
}

func TestAuditVerifyDetectsAlteredAndDeletedRows(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")
	au := postgres.Auditor{}
	for i := 0; i < 4; i++ {
		err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
			return au.Append(ctx, tx, postgres.Entry{TenantID: a.id, Action: "x", Target: "t", Payload: map[string]any{"i": i}})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	verify := func() postgres.ChainResult {
		var res postgres.ChainResult
		err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
			var err error
			res, err = au.VerifyChain(ctx, tx, a.id)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if r := verify(); !r.OK {
		t.Fatalf("pristine chain must verify: %+v", r)
	}

	// Tamper as the superuser with triggers off (replica role): the only way
	// to alter rows, and exactly what the hash chain must detect.
	conn, err := owner.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`SET session_replication_role = replica`)
	exec(`UPDATE audit_log SET target = 'forged' WHERE tenant_id = $1 AND seq = 2`, a.id)
	if r := verify(); r.OK || r.BrokenSeq != 2 {
		t.Errorf("altered row 2: res=%+v, want broken at seq 2", r)
	}
	exec(`UPDATE audit_log SET target = 't' WHERE tenant_id = $1 AND seq = 2`, a.id)
	if r := verify(); !r.OK {
		t.Fatalf("restored chain must verify again: %+v", r)
	}
	exec(`DELETE FROM audit_log WHERE tenant_id = $1 AND seq = 3`, a.id)
	if r := verify(); r.OK || r.BrokenSeq != 3 {
		t.Errorf("deleted row 3: res=%+v, want broken at seq 3", r)
	}
}

func TestAuditLogRejectsUpdateAndDeleteAndRecordsTheAttempt(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")
	au := postgres.Auditor{}
	err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		return au.Append(ctx, tx, postgres.Entry{TenantID: a.id, Action: "x", Target: "t"})
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, stmt := range []string{`UPDATE audit_log SET target = 'z'`, `DELETE FROM audit_log`} {
		err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
			_, err := tx.ExecContext(ctx, stmt)
			return err
		})
		if err == nil || !postgres.IsTamperError(err) {
			t.Fatalf("%q as shield_app: err = %v, want a tamper error", stmt, err)
		}
		if rerr := au.RecordTamperAttempt(ctx, appdb, a.id, actor, "203.0.113.7", stmt); rerr != nil {
			t.Fatal(rerr)
		}
	}
	// Even the owner is stopped by the trigger.
	for _, stmt := range []string{`UPDATE audit_log SET target = 'z'`, `DELETE FROM audit_log`, `TRUNCATE audit_log`} {
		if _, err := owner.ExecContext(ctx, stmt); err == nil || !postgres.IsTamperError(err) {
			t.Errorf("%q as owner: err = %v, want trigger rejection", stmt, err)
		}
	}

	var n int
	if err := owner.QueryRowContext(ctx,
		`SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'audit_tamper_attempt'`, a.id).Scan(&n); err != nil || n != 2 {
		t.Errorf("recorded tamper attempts = %d (err %v), want 2", n, err)
	}
	var res postgres.ChainResult
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		var err error
		res, err = au.VerifyChain(ctx, tx, a.id)
		return err
	})
	if err != nil || !res.OK || res.Entries != 3 {
		t.Errorf("chain after attempts: res=%+v err=%v, want OK with 3 entries", res, err)
	}
	if postgres.IsTamperError(context.Canceled) {
		t.Error("unrelated errors are not tamper errors")
	}
}

func TestPlatformAuditEventsAreOnlyVisibleToPlatformAdmin(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")
	au := postgres.Auditor{}

	err := postgres.WithPlatformTx(ctx, appdb, func(tx *postgres.Tx) error {
		return au.Append(ctx, tx, postgres.Entry{Action: "tenant.create", Target: a.id})
	})
	if err != nil {
		t.Fatal(err)
	}
	count := func(tx *postgres.Tx) (n int) {
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id IS NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var asTenant, asPlatform int
	if err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error { asTenant = count(tx); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := postgres.WithPlatformTx(ctx, appdb, func(tx *postgres.Tx) error { asPlatform = count(tx); return nil }); err != nil {
		t.Fatal(err)
	}
	if asTenant != 0 || asPlatform != 1 {
		t.Errorf("platform events: tenant sees %d (want 0), platform_admin sees %d (want 1)", asTenant, asPlatform)
	}
	// A tenant context cannot forge platform events either.
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		return au.Append(ctx, tx, postgres.Entry{Action: "tenant.create", Target: "x"})
	})
	if err == nil {
		t.Error("tenant context must not append platform events")
	}
}
