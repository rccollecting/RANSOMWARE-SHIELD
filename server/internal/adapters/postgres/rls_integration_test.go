//go:build integration

package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/testutil"
)

// seedSQL inserts one row for tenant t into each root table with a tenant_id.
// A new tenant table without an entry here fails TestRLSMatrix on purpose:
// every tenant table must be covered by the isolation suite.
var seedSQL = map[string]func(t, host, inc string) string{
	"users": func(t, _, _ string) string {
		return fmt.Sprintf(`INSERT INTO users (tenant_id, email, password_hash, role) VALUES ('%s', '%s@x.test', 'h', 'viewer')`, t, t)
	},
	"hosts": func(t, _, _ string) string {
		return fmt.Sprintf(`INSERT INTO hosts (tenant_id, hostname) VALUES ('%s', 'h2')`, t)
	},
	"enrollment_tokens": func(t, _, _ string) string {
		return fmt.Sprintf(`INSERT INTO enrollment_tokens (tenant_id, token_hash, expires_at) VALUES ('%s', decode(replace('%s','-',''),'hex'), now())`, t, t)
	},
	"tenant_keys": func(t, _, _ string) string {
		return fmt.Sprintf(`INSERT INTO tenant_keys (tenant_id, signing_key_enc, nats_account_jwt, nats_account_seed_enc) VALUES ('%s', '\x00', 'jwt', '\x00')`, t)
	},
	"policies": func(t, _, _ string) string {
		return fmt.Sprintf(`INSERT INTO policies (tenant_id, version, body) VALUES ('%s', 1, '{}')`, t)
	},
	"allowlist_entries": func(t, _, _ string) string {
		return fmt.Sprintf(`INSERT INTO allowlist_entries (tenant_id, scope, kind, value, reason) VALUES ('%s', 'tenant', 'sha256', 'v', 'r')`, t)
	},
	"signals": func(t, h, _ string) string {
		return fmt.Sprintf(`INSERT INTO signals (tenant_id, host_id, ts, kind) VALUES ('%s', '%s', now(), 'k')`, t, h)
	},
	"decisions": func(t, h, _ string) string {
		return fmt.Sprintf(`INSERT INTO decisions (tenant_id, host_id, ts) VALUES ('%s', '%s', now())`, t, h)
	},
	"incidents": func(t, h, _ string) string {
		return fmt.Sprintf(`INSERT INTO incidents (tenant_id, host_id, state) VALUES ('%s', '%s', 'open')`, t, h)
	},
	"sessions": func(t, _, _ string) string {
		return fmt.Sprintf(`WITH u AS (INSERT INTO users (tenant_id, email, password_hash, role) VALUES ('%[1]s', 's-%[1]s@x.test', 'h', 'viewer') RETURNING id)
INSERT INTO sessions (tenant_id, user_id, token_hash, csrf_token, expires_at) SELECT '%[1]s', id, decode(replace('%[1]s','-',''),'hex'), 'c', now() FROM u`, t)
	},
	"audit_log": func(t, _, _ string) string {
		return fmt.Sprintf(`INSERT INTO audit_log (tenant_id, seq, action, target, prev_hash, hash) VALUES ('%s', 1, 'seed', 'x', '\x00', '\x01')`, t)
	},
	"ingest_dead_letters": func(t, _, _ string) string {
		return fmt.Sprintf(`INSERT INTO ingest_dead_letters (tenant_id, subject, deliveries, cause, payload) VALUES ('%s', 's', 10, 'c', '\x00')`, t)
	},
	"incident_events": func(t, _, inc string) string {
		return fmt.Sprintf(`INSERT INTO incident_events (tenant_id, incident_id, kind) VALUES ('%s', '%s', 'k')`, t, inc)
	},
}

type tenantFixture struct{ id, host, incident string }

func newTenant(t *testing.T, owner *sql.DB, name string) tenantFixture {
	t.Helper()
	ctx := context.Background()
	var f tenantFixture
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(owner.QueryRowContext(ctx, `INSERT INTO tenants (name) VALUES ($1) RETURNING id::text`, name).Scan(&f.id))
	must(owner.QueryRowContext(ctx, `INSERT INTO hosts (tenant_id, hostname) VALUES ($1, 'h1') RETURNING id::text`, f.id).Scan(&f.host))
	must(owner.QueryRowContext(ctx, `INSERT INTO incidents (tenant_id, host_id, state) VALUES ($1, $2, 'open') RETURNING id::text`, f.id, f.host).Scan(&f.incident))
	return f
}

// tenantTables discovers root tables with a tenant_id column from the catalog.
func tenantTables(t *testing.T, owner *sql.DB) []string {
	t.Helper()
	rows, err := owner.Query(`
SELECT c.relname FROM pg_class c
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition
ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRLSMatrixTenantAcannotTouchTenantB(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a, b := newTenant(t, owner, "a"), newTenant(t, owner, "b")

	tables := tenantTables(t, owner)
	if len(tables) < 9 {
		t.Fatalf("catalog discovery found %d tables, want >= 9: %v", len(tables), tables)
	}
	for _, tbl := range tables {
		seed, ok := seedSQL[tbl]
		if !ok {
			t.Fatalf("table %s has tenant_id but no entry in seedSQL: add it to the RLS suite", tbl)
		}
		for _, f := range []tenantFixture{a, b} {
			if _, err := owner.ExecContext(ctx, seed(f.id, f.host, f.incident)); err != nil {
				t.Fatalf("seed %s: %v", tbl, err)
			}
		}
	}

	for _, tbl := range tables {
		err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
			var own, foreign int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+tbl).Scan(&own); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+tbl+` WHERE tenant_id = $1`, b.id).Scan(&foreign); err != nil {
				return err
			}
			if own < 1 || foreign != 0 {
				t.Errorf("%s as A: own=%d (want >=1) foreign=%d (want 0)", tbl, own, foreign)
			}
			// B's rows are invisible to writes too: nothing matched, nothing changed.
			// audit_log is immutable for shield_app (UPDATE/DELETE error out):
			// that is asserted in audit_integration_test.go.
			if tbl == "audit_log" {
				return nil
			}
			for _, stmt := range []string{
				`UPDATE ` + tbl + ` SET tenant_id = tenant_id WHERE tenant_id = $1`,
				`DELETE FROM ` + tbl + ` WHERE tenant_id = $1`,
			} {
				res, err := tx.ExecContext(ctx, stmt, b.id)
				if err != nil {
					t.Errorf("%s: %q: %v", tbl, stmt, err)
					continue
				}
				if n, _ := res.RowsAffected(); n != 0 {
					t.Errorf("%s: %q affected %d foreign rows", tbl, stmt, n)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", tbl, err)
		}

		// Inserting a row owned by B from A's context violates WITH CHECK.
		err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
			_, err := tx.ExecContext(ctx, seedSQL[tbl](b.id, b.host, b.incident))
			return err
		})
		if err == nil {
			t.Errorf("%s: cross-tenant insert must fail", tbl)
		}
	}

	// B's rows are still all there (owner bypasses RLS).
	for _, tbl := range tables {
		var n int
		if err := owner.QueryRowContext(ctx, `SELECT count(*) FROM `+tbl+` WHERE tenant_id = $1`, b.id).Scan(&n); err != nil || n < 1 {
			t.Errorf("%s: B rows = %d (err %v)", tbl, n, err)
		}
	}
}

func TestNoTenantContextFailsClosedAndPooledConnDoesNotLeakTenant(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")

	// One connection only: the next statement reuses the connection that just
	// served tenant A, so a leaked setting would show A's incident.
	appdb.SetMaxOpenConns(1)

	var seen int
	err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM incidents`).Scan(&seen)
	})
	if err != nil || seen != 1 {
		t.Fatalf("with tenant: seen=%d err=%v, want 1", seen, err)
	}

	var n int
	if err := appdb.QueryRowContext(ctx, `SELECT count(*) FROM incidents`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("recycled connection saw %d incidents without tenant, want 0", n)
	}
	var setting string
	if err := appdb.QueryRowContext(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&setting); err != nil {
		t.Fatal(err)
	}
	if setting != "" {
		t.Errorf("app.tenant_id leaked onto the pooled connection: %q", setting)
	}
	if _, err := appdb.ExecContext(ctx, `INSERT INTO incidents (tenant_id, state) VALUES ($1, 'open')`, a.id); err == nil {
		t.Error("insert without tenant context must fail")
	}
}

func TestWithTenantTxCommitsAndRollsBack(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")
	boom := errors.New("boom")

	err := postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO incidents (tenant_id, state) VALUES ($1, 'open')`, a.id); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want boom", err)
	}
	count := func() (n int) {
		if err := owner.QueryRowContext(ctx, `SELECT count(*) FROM incidents WHERE tenant_id = $1`, a.id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 1 {
		t.Errorf("after failing fn: %d incidents, want 1 (rolled back)", n)
	}
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO incidents (tenant_id, state) VALUES ($1, 'open')`, a.id)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Errorf("after ok fn: %d incidents, want 2 (committed)", n)
	}
}

func TestIncidentStateByIDOfAnotherTenantIsNotFound(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a, b := newTenant(t, owner, "a"), newTenant(t, owner, "b")

	state, err := postgres.IncidentState(ctx, appdb, a.id, a.incident)
	if err != nil || state != "open" {
		t.Fatalf("own incident: state=%q err=%v, want open", state, err)
	}
	_, err = postgres.IncidentState(ctx, appdb, a.id, b.incident)
	if !errors.Is(err, postgres.ErrNotFound) {
		t.Errorf("other tenant's incident: err = %v, want ErrNotFound", err)
	}
}
