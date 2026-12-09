//go:build integration

// Package testutil holds integration helpers (real Postgres via testcontainers).
package testutil

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"sync"
	"testing"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
)

// Image is pinned by digest so CI and local runs use the same Postgres.
const Image = "postgres:17-alpine@sha256:cc4e2396139bef278ab10859a6c70354cdf388d845381a01ca0aadce12f104c0"

// Owner credentials match the compose deployment: shield_owner is the
// bootstrap superuser that runs migrations.
const (
	OwnerUser     = "shield_owner"
	OwnerPassword = "test-owner-pw"
	DBName        = "shield"
)

// One Postgres container per test process, started lazily. It is never
// terminated explicitly: testcontainers' reaper (Ryuk) removes it once the
// test binary exits, so packages need no TestMain.
var (
	serverOnce sync.Once
	serverDSN  string // owner DSN on the bootstrap database
	serverErr  error
)

func server(t testing.TB) string {
	t.Helper()
	serverOnce.Do(func() {
		ctx := context.Background()
		ctr, err := tcpostgres.Run(ctx, Image,
			tcpostgres.WithDatabase(DBName),
			tcpostgres.WithUsername(OwnerUser),
			tcpostgres.WithPassword(OwnerPassword),
			tcpostgres.BasicWaitStrategies(),
		)
		if err != nil {
			serverErr = err
			if ctr != nil {
				_ = testcontainers.TerminateContainer(ctr)
			}
			return
		}
		serverDSN, serverErr = ctr.ConnectionString(ctx, "sslmode=disable")
	})
	if serverErr != nil {
		t.Fatalf("start postgres: %v", serverErr)
	}
	return serverDSN
}

// StartPostgres returns the owner DSN of a new, empty database (no migrations)
// on the shared server. The database is dropped when the test ends. Roles are
// cluster-wide, so a test that calls app.Migrate here changes the shield_app
// password for the whole process; MigratedDB resets it on every call.
func StartPostgres(t testing.TB) string {
	t.Helper()
	return createDatabase(t, "")
}

// withDatabase returns dsn pointing at database name.
func withDatabase(t testing.TB, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// createMu serializes CREATE DATABASE ... TEMPLATE: Postgres rejects it while
// another session is connected to the template, and concurrent clones race.
var createMu sync.Mutex

// createDatabase creates a uniquely named database (cloned from template when
// not empty), registers its drop and returns its owner DSN.
func createDatabase(t testing.TB, template string) string {
	t.Helper()
	base := server(t)
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	name := "t_" + hex.EncodeToString(b[:])

	stmt := `CREATE DATABASE ` + name
	if template != "" {
		stmt += ` TEMPLATE ` + template
	}
	createMu.Lock()
	err := execAdmin(base, stmt)
	createMu.Unlock()
	if err != nil {
		t.Fatalf("%s: %v", stmt, err)
	}
	t.Cleanup(func() { _ = execAdmin(base, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`) })
	return withDatabase(t, base, name)
}

func execAdmin(dsn, stmt string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	_, err = db.Exec(stmt)
	return err
}
