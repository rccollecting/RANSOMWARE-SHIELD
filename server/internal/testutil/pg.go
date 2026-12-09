//go:build integration

// Package testutil holds integration helpers (real Postgres via testcontainers).
package testutil

import (
	"context"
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

// StartPostgres starts a throwaway Postgres and returns the owner DSN.
// The container is terminated when the test ends.
func StartPostgres(t testing.TB) string {
	t.Helper()
	ctx := context.Background()
	ctr, err := tcpostgres.Run(ctx, Image,
		tcpostgres.WithDatabase(DBName),
		tcpostgres.WithUsername(OwnerUser),
		tcpostgres.WithPassword(OwnerPassword),
		tcpostgres.BasicWaitStrategies(),
	)
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(ctr) })

	dsn, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("connection string: %v", err)
	}
	return dsn
}
