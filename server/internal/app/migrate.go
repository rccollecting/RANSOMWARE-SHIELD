package app

import (
	"context"
	"database/sql"
	"fmt"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver
	"github.com/pressly/goose/v3"

	"ransomware-shield/server/migrations"
)

// Migrate applies all pending migrations on dsn. When appPassword is not empty
// it also gives the shield_app role a login with that password.
func Migrate(ctx context.Context, dsn, appPassword string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = db.Close() }()

	goose.SetBaseFS(migrations.FS)
	if err := goose.SetDialect("postgres"); err != nil {
		return fmt.Errorf("goose dialect: %w", err)
	}
	if err := goose.UpContext(ctx, db, "."); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	if appPassword == "" {
		return nil
	}
	// ALTER ROLE does not accept bind parameters: let the server quote the literal.
	var stmt string
	if err := db.QueryRowContext(ctx,
		`SELECT format('ALTER ROLE shield_app LOGIN PASSWORD %L', $1::text)`, appPassword).Scan(&stmt); err != nil {
		return fmt.Errorf("prepare app role: %w", err)
	}
	if _, err := db.ExecContext(ctx, stmt); err != nil {
		return fmt.Errorf("set app role login: %w", err)
	}
	return nil
}
