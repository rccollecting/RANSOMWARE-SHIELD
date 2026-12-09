//go:build integration

package testutil

import (
	"context"
	"database/sql"
	"net/url"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"ransomware-shield/server/internal/app"
)

// AppPassword is the shield_app password used by MigratedDB.
const AppPassword = "test-app-pw"

// MigratedDB starts Postgres, applies every migration and returns two pools:
// owner (shield_owner, superuser, bypasses RLS: for seeding and tampering) and
// appdb (shield_app, the runtime role subject to RLS).
func MigratedDB(t testing.TB) (owner, appdb *sql.DB) {
	t.Helper()
	dsn := StartPostgres(t)
	if err := app.Migrate(context.Background(), dsn, AppPassword); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	owner = open(t, dsn)

	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("shield_app", AppPassword)
	return owner, open(t, u.String())
}

func open(t testing.TB, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}
