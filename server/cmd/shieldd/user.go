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

const userUsage = "usage: shieldd user create-platform-admin --email EMAIL --password-file PATH | " +
	"shieldd user reset-totp --email EMAIL --identity-verified"

// userCommand runs the operator-only user commands (platform_admin level).
func userCommand(ctx context.Context, cfg app.Config, args []string) error {
	if len(args) == 0 {
		return errors.New(userUsage)
	}
	fs := flag.NewFlagSet("user "+args[0], flag.ContinueOnError)
	email := fs.String("email", "", "user email")
	pwFile := fs.String("password-file", "", "file with the initial password (create-platform-admin)")
	verified := fs.Bool("identity-verified", false, "confirm that the person was identified out of band (reset-totp)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *email == "" {
		return errors.New(userUsage)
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

	switch args[0] {
	case "create-platform-admin":
		if *pwFile == "" {
			return errors.New(userUsage)
		}
		raw, err := os.ReadFile(*pwFile)
		if err != nil {
			return fmt.Errorf("read password file: %w", err)
		}
		pw := strings.TrimRight(string(raw), "\r\n")
		if len(pw) < minOwnerPasswordLen {
			return fmt.Errorf("password must have at least %d characters", minOwnerPasswordLen)
		}
		hash, err := app.HashPassword(pw)
		if err != nil {
			return err
		}
		id, err := st.CreatePlatformAdmin(ctx, *email, hash)
		if err != nil {
			return fmt.Errorf("create platform admin: %w", err)
		}
		fmt.Println("platform admin created:", id, "(TOTP is enrolled at the first login)")
		return nil
	case "reset-totp":
		// docs/runbooks/totp-reset.md: identity is verified out of band first.
		if !*verified {
			return errors.New("refusing to reset: pass --identity-verified only after verifying the person out of band (docs/runbooks/totp-reset.md)")
		}
		if err := st.ResetTOTPByPlatform(ctx, *email); err != nil {
			return fmt.Errorf("reset totp: %w", err)
		}
		fmt.Println("totp cleared: the user enrolls a new authenticator at the next login")
		return nil
	default:
		return errors.New(userUsage)
	}
}
