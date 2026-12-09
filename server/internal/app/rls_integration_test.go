//go:build integration

package app_test

import (
	"context"
	"database/sql"
	"net/url"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/testutil"
)

const appPassword = "app-pw"

// migrated returns an owner connection and an app-role (shield_app) connection
// on a freshly migrated database.
func migrated(t *testing.T) (owner, appdb *sql.DB) {
	t.Helper()
	dsn := testutil.StartPostgres(t)
	if err := app.Migrate(context.Background(), dsn, appPassword); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	owner, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("shield_app", appPassword)
	appdb, err = sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = appdb.Close() })
	return owner, appdb
}

func TestE1SchemaHasForcedRLSOnEveryTenantTable(t *testing.T) {
	owner, _ := migrated(t)
	ctx := context.Background()

	for _, tbl := range []string{
		"enrollment_tokens", "policies", "allowlist_entries", "signals", "decisions", "incidents", "incident_events",
	} {
		var ok bool
		if err := owner.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+tbl).Scan(&ok); err != nil || !ok {
			t.Errorf("table %s missing (err=%v)", tbl, err)
		}
	}

	// Every relation with a tenant_id column (partitions included) must have
	// RLS enabled, forced and the tenant_isolation policy.
	rows, err := owner.QueryContext(ctx, `
SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
       EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = c.relname AND p.policyname = 'tenant_isolation')
FROM pg_class c
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var name string
		var enabled, forced, policy bool
		if err := rows.Scan(&name, &enabled, &forced, &policy); err != nil {
			t.Fatal(err)
		}
		n++
		if !enabled || !forced || !policy {
			t.Errorf("%s: enabled=%v forced=%v policy=%v", name, enabled, forced, policy)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 9 {
		t.Errorf("only %d tenant tables found, expected at least 9 (partitions included)", n)
	}

	var super, bypass bool
	if err := owner.QueryRowContext(ctx,
		`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'shield_app'`).Scan(&super, &bypass); err != nil {
		t.Fatal(err)
	}
	if super || bypass {
		t.Errorf("shield_app super=%v bypassrls=%v", super, bypass)
	}
}

func TestRLSFailsClosedAndIsolatesTenants(t *testing.T) {
	owner, appdb := migrated(t)
	ctx := context.Background()

	var a, b string
	for i, dst := range []*string{&a, &b} {
		if err := owner.QueryRowContext(ctx, `INSERT INTO tenants (name) VALUES ($1) RETURNING id::text`, []string{"a", "b"}[i]).Scan(dst); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.ExecContext(ctx, `INSERT INTO incidents (tenant_id, state) VALUES ($1, 'awaiting_approval')`, *dst); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.ExecContext(ctx, `INSERT INTO signals (tenant_id, ts, kind) VALUES ($1, now(), 'x')`, *dst); err != nil {
			t.Fatal(err)
		}
	}

	count := func(tx *sql.Tx, table string) int {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// No tenant set: zero rows (fail closed).
	tx, err := appdb.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"incidents", "signals"} {
		if n := count(tx, tbl); n != 0 {
			t.Errorf("%s without tenant: %d rows, want 0", tbl, n)
		}
	}
	_ = tx.Rollback()

	// Tenant A set locally: only A's rows, and writing for B is rejected.
	tx, err = appdb.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, a); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"incidents", "signals"} {
		if n := count(tx, tbl); n != 1 {
			t.Errorf("%s as tenant A: %d rows, want 1", tbl, n)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO incidents (tenant_id, state) VALUES ($1, 'open')`, b); err == nil {
		t.Error("cross-tenant insert must be rejected by WITH CHECK")
	}
}

func TestPendingJobsFunctionReturnsOnlyTenantAndID(t *testing.T) {
	owner, appdb := migrated(t)
	ctx := context.Background()
	for _, name := range []string{"a", "b"} {
		var id string
		if err := owner.QueryRowContext(ctx, `INSERT INTO tenants (name) VALUES ($1) RETURNING id::text`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.ExecContext(ctx, `INSERT INTO incidents (tenant_id, state) VALUES ($1, 'awaiting_approval')`, id); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := appdb.QueryContext(ctx, `SELECT * FROM shield_pending_incidents()`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, _ := rows.Columns()
	if len(cols) != 2 || cols[0] != "tenant_id" || cols[1] != "id" {
		t.Errorf("columns = %v, want [tenant_id id]", cols)
	}
	n := 0
	for rows.Next() {
		n++
	}
	if n != 2 {
		t.Errorf("pending rows across tenants = %d, want 2", n)
	}
}
