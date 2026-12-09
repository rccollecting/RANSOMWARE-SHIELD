//go:build integration

package app_test

import (
	"context"
	"database/sql"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/testutil"
)

func TestMigrateAppliesBaseSchema(t *testing.T) {
	dsn := testutil.StartPostgres(t)
	ctx := context.Background()

	if err := app.Migrate(ctx, dsn, "app-pw"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Idempotent: a second run is a no-op.
	if err := app.Migrate(ctx, dsn, "app-pw"); err != nil {
		t.Fatalf("second migrate: %v", err)
	}

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	for _, tbl := range []string{"tenants", "users", "hosts"} {
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+tbl).Scan(&ok); err != nil || !ok {
			t.Errorf("table %s missing (err=%v)", tbl, err)
		}
	}

	var bypass, canLogin bool
	if err := db.QueryRowContext(ctx,
		`SELECT rolbypassrls, rolcanlogin FROM pg_roles WHERE rolname = 'shield_app'`).Scan(&bypass, &canLogin); err != nil {
		t.Fatal(err)
	}
	if bypass || !canLogin {
		t.Errorf("shield_app bypassrls=%v canlogin=%v, want false/true", bypass, canLogin)
	}
}
