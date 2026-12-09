package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"

	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
)

// secretsCommand runs `shieldd secrets rotate-master`. The operator puts the
// new key in SHIELD_MASTER_KEY_FILE as "v<N+1>:<base64>" and keeps the old one
// in SHIELD_MASTER_KEY_PREVIOUS_FILE; afterwards the previous key is removed
// and stops opening anything (docs/runbooks/secrets.md).
func secretsCommand(ctx context.Context, cfg app.Config, args []string) error {
	if len(args) != 1 || args[0] != "rotate-master" {
		return errors.New("usage: shieldd secrets rotate-master")
	}
	if cfg.MasterKey == "" {
		return errors.New("missing required variable SHIELD_MASTER_KEY_FILE (the new key, as v<N>:<base64>)")
	}
	keys, err := cfg.Keyring()
	if err != nil {
		return err
	}
	db, err := sql.Open("pgx", cfg.DB.DSN(cfg.DB.OwnerUser, cfg.DB.OwnerPassword))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = db.Close() }()

	res, err := postgres.Rotator{DB: db, Keys: keys, SecretsDir: cfg.SecretsDir, TOTPContext: app.TOTPContext}.Run(ctx)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(os.Stdout, "master key rotated to v%d: %d values re-encrypted\n", keys.Current(), res.Resealed)
	if res.Resealed == 0 {
		_, _ = fmt.Fprintln(os.Stdout, "nothing to do: every value was already at that version")
	}
	return nil
}
