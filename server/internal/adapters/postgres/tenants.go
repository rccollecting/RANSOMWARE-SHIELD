package postgres

import (
	"context"
	"database/sql"
)

// ListTenants returns the id of every tenant. It is for the cross-tenant
// services (ingest supervisor, worker), which then act on each tenant inside
// its own WithTenantTx.
func ListTenants(ctx context.Context, db *sql.DB) ([]string, error) {
	var ids []string
	err := WithPlatformTx(ctx, db, func(tx *Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id::text FROM tenants ORDER BY created_at, id`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	return ids, err
}
