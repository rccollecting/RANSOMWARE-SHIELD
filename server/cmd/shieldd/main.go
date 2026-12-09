// Command shieldd is the control-plane binary.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver

	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/keyring"
)

func main() {
	if err := run(os.Args[1:], os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "shieldd:", err)
		os.Exit(1)
	}
}

func run(args []string, getenv func(string) string) error {
	if len(args) == 0 {
		return errors.New("usage: shieldd api|ingest|worker|migrate|pki|doctor|secrets|tenant|user|healthcheck")
	}
	switch args[0] {
	case "api", "migrate", "tenant", "user", "ingest", "worker", "secrets":
	case "healthcheck":
		return healthcheckCommand(getenv)
	case "pki":
		return pkiCommand(args[1:], getenv)
	case "doctor":
		return doctorCommand(os.Stdout, getenv)
	default:
		return fmt.Errorf("unknown subcommand %q (want api|ingest|worker|migrate|pki|doctor|secrets|tenant|user|healthcheck)", args[0])
	}

	cfg, err := app.Load(getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if args[0] == "migrate" {
		return app.Migrate(ctx, cfg.DB.DSN(cfg.DB.OwnerUser, cfg.DB.OwnerPassword), cfg.DB.AppPassword)
	}
	switch args[0] {
	case "tenant":
		return tenantCommand(ctx, cfg, args[1:])
	case "user":
		return userCommand(ctx, cfg, args[1:])
	case "ingest":
		return ingestCommand(ctx, cfg, getenv)
	case "worker":
		return workerCommand(ctx, cfg, getenv)
	case "secrets":
		return secretsCommand(ctx, cfg, args[1:])
	}
	return serve(ctx, cfg)
}

// dbPinger adapts *sql.DB to app.Pinger.
type dbPinger struct{ db *sql.DB }

func (p dbPinger) Ping(ctx context.Context) error { return p.db.PingContext(ctx) }

func serve(ctx context.Context, cfg app.Config) error {
	if cfg.DB.AppPassword == "" {
		return errors.New("missing required variable SHIELD_DB_APP_PASSWORD (or SHIELD_DB_APP_PASSWORD_FILE)")
	}
	db, err := sql.Open("pgx", cfg.DB.DSN("shield_app", cfg.DB.AppPassword))
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = db.Close() }()

	keys, err := cfg.Keyring()
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           routes(db, keys, cfg.TrustedProxies, func() []string { return secretsWarnings(cfg.SecretsDir) }),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("shieldd api listening", "addr", cfg.ListenAddr)

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}

// sessionTTL is how long a login lasts before the user must authenticate again.
const sessionTTL = 8 * time.Hour

// routes serves health checks and the authenticated API under /api/.
func routes(db *sql.DB, keys *keyring.Ring, trustedProxies []netip.Prefix, warnings func() []string) http.Handler {
	root := http.NewServeMux()
	auth := &app.Auth{
		Store: &postgres.AuthStore{DB: db}, Now: time.Now, TTL: sessionTTL, Keys: keys,
		IPs:    app.NewIPLimiter(app.IPAttempts, app.IPWindow, time.Now),
		Issuer: "Ransomware Shield", TrustedProxies: trustedProxies,
	}
	auth.Routes(root)
	mountEnrollment(root, auth, db, keys, trustedProxies)
	root.Handle("/", app.NewHandlerWithWarnings(dbPinger{db}, warnings))
	return root
}
