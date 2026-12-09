//go:build integration

package testutil

import (
	"context"
	"database/sql"
	"net/url"
	"sync"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"ransomware-shield/server/internal/app"
)

// AppPassword is the shield_app password used by MigratedDB.
const AppPassword = "test-app-pw"

const templateDB = "shield_tmpl"

var (
	tmplOnce sync.Once
	tmplErr  error
)

// ensureTemplate migrates a template database once per process. No session
// stays connected to it, so it can be cloned.
func ensureTemplate(t testing.TB) {
	t.Helper()
	base := server(t)
	tmplOnce.Do(func() {
		if tmplErr = execAdmin(base, `CREATE DATABASE `+templateDB); tmplErr != nil {
			return
		}
		tmplErr = app.Migrate(context.Background(), withDatabase(t, base, templateDB), AppPassword)
	})
	if tmplErr != nil {
		t.Fatalf("build template database: %v", tmplErr)
	}
}

// MigratedDB returns two pools on a fresh database cloned from a migrated
// template: owner (shield_owner, superuser, bypasses RLS: for seeding and
// tampering) and appdb (shield_app, the runtime role subject to RLS).
func MigratedDB(t testing.TB) (owner, appdb *sql.DB) {
	t.Helper()
	ensureTemplate(t)
	dsn := createDatabase(t, templateDB)
	owner = open(t, dsn)

	// Roles are cluster-wide: another test may have changed the password via
	// app.Migrate(StartPostgres(t), ...). Re-assert it.
	var stmt string
	if err := owner.QueryRow(
		`SELECT format('ALTER ROLE shield_app LOGIN PASSWORD %L', $1::text)`, AppPassword).Scan(&stmt); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(stmt); err != nil {
		t.Fatalf("reset app role: %v", err)
	}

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
