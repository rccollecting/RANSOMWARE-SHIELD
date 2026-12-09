package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
)

const minOwnerPasswordLen = 12

// tenantCommand runs `shieldd tenant create`, the platform_admin operation
// that registers a tenant and its first owner. The owner password is read from
// a file, never from a flag or the environment, so it stays out of ps and logs.
func tenantCommand(ctx context.Context, cfg app.Config, args []string) error {
	if len(args) == 0 || args[0] != "create" {
		return errors.New("usage: shieldd tenant create --name NAME --owner-email EMAIL --owner-password-file PATH")
	}
	fs := flag.NewFlagSet("tenant create", flag.ContinueOnError)
	name := fs.String("name", "", "tenant name")
	email := fs.String("owner-email", "", "email of the first owner")
	pwFile := fs.String("owner-password-file", "", "file with the owner's initial password")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *name == "" || *email == "" || *pwFile == "" {
		return errors.New("--name, --owner-email and --owner-password-file are required")
	}
	raw, err := os.ReadFile(*pwFile)
	if err != nil {
		return fmt.Errorf("read owner password file: %w", err)
	}
	pw := strings.TrimRight(string(raw), "\r\n")
	if len(pw) < minOwnerPasswordLen {
		return fmt.Errorf("owner password must have at least %d characters", minOwnerPasswordLen)
	}
	hash, err := app.HashPassword(pw)
	if err != nil {
		return err
	}
	if cfg.DB.AppPassword == "" {
		return errors.New("missing required variable SHIELD_DB_APP_PASSWORD (or SHIELD_DB_APP_PASSWORD_FILE)")
	}
	db, err := sql.Open("pgx", cfg.DB.DSN("shield_app", cfg.DB.AppPassword))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = db.Close() }()

	st := &postgres.AuthStore{DB: db}
	id, err := st.CreateTenant(ctx, *name)
	if err != nil {
		return fmt.Errorf("create tenant: %w", err)
	}
	if _, err := st.BootstrapOwner(ctx, id, *email, hash); err != nil {
		return fmt.Errorf("create owner (tenant %s was created): %w", id, err)
	}
	fmt.Println("tenant created:", id)
	return nil
}
