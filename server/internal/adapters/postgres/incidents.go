package postgres

import (
	"context"
	"database/sql"
	"errors"
)

// IncidentState returns the state of an incident of the given tenant. An
// incident of another tenant is indistinguishable from a missing one.
func IncidentState(ctx context.Context, db *sql.DB, tenant, id string) (string, error) {
	var state string
	err := WithTenantTx(ctx, db, tenant, func(tx *Tx) error {
		return tx.QueryRowContext(ctx, `SELECT state FROM incidents WHERE id = $1`, id).Scan(&state)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return state, err
}
