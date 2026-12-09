// Package postgres is the Postgres adapter. Every query on tenant data runs
// inside WithTenantTx so row level security sees the tenant of the request.
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"ransomware-shield/server/internal/domain"
)

// Tx is the transaction handed to callbacks.
type Tx = sql.Tx

var (
	// ErrInvalidTenant is returned when the tenant id is not a canonical lowercase uuid.
	ErrInvalidTenant = errors.New("invalid tenant id")
	// ErrNotFound hides whether a row does not exist or belongs to another tenant.
	ErrNotFound = domain.ErrNotFound
)

// ValidTenantID reports whether s is a canonical lowercase uuid
// (8-4-4-4-12 hex digits).
func ValidTenantID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'):
		default:
			return false
		}
	}
	return true
}

// WithTenantTx runs fn in a transaction whose app.tenant_id is set with
// set_config(..., true): the setting is transaction-local, so a pooled
// connection never carries a tenant into the next request. fn's error rolls
// the transaction back; nil commits it.
func WithTenantTx(ctx context.Context, db *sql.DB, tenant string, fn func(*Tx) error) error {
	if !ValidTenantID(tenant) {
		return ErrInvalidTenant
	}
	return inTx(ctx, db, `SELECT set_config('app.tenant_id', $1, true)`, tenant, fn)
}

// WithPlatformTx is WithTenantTx for platform_admin work: it sets the
// transaction-local app.platform_admin flag that unlocks platform audit events
// and the tenants table. Callers must have authorized platform_admin first.
func WithPlatformTx(ctx context.Context, db *sql.DB, fn func(*Tx) error) error {
	return inTx(ctx, db, `SELECT set_config('app.platform_admin', $1, true)`, "on", fn)
}

func inTx(ctx context.Context, db *sql.DB, setSQL, setArg string, fn func(*Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit
	if _, err := tx.ExecContext(ctx, setSQL, setArg); err != nil {
		return fmt.Errorf("set context: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}
