package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
)

const (
	healthTimeout   = 3 * time.Second
	defaultListen   = ":8080"
	tenantRescan    = 30 * time.Second
	readyPingBudget = 2 * time.Second
)

// healthcheckCommand is the container healthcheck of the distroless image: it
// needs no secrets, only the listen address.
func healthcheckCommand(getenv func(string) string) error {
	addr := getenv("SHIELD_LISTEN_ADDR")
	if addr == "" {
		addr = defaultListen
	}
	return app.HealthCheck(context.Background(), addr, healthTimeout)
}

// openAppDB opens the runtime (RLS-subject) pool.
func openAppDB(cfg app.Config) (*sql.DB, error) {
	if cfg.DB.AppPassword == "" {
		return nil, errors.New("missing required variable SHIELD_DB_APP_PASSWORD (or SHIELD_DB_APP_PASSWORD_FILE)")
	}
	db, err := sql.Open("pgx", cfg.DB.DSN("shield_app", cfg.DB.AppPassword))
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	return db, nil
}

// serveHealth serves /healthz and /readyz until ctx is done.
func serveHealth(ctx context.Context, addr string, ready app.Pinger) error {
	srv := &http.Server{Addr: addr, Handler: app.NewHandler(ready), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}

// natsLinks is the readiness of the tenant connections of the ingest.
type natsLinks struct {
	mu    sync.Mutex
	conns map[string]*nats.Conn
}

func (l *natsLinks) Ping(context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for tenant, nc := range l.conns {
		if !nc.IsConnected() {
			return fmt.Errorf("nats connection of tenant %s is down", tenant)
		}
	}
	return nil
}

// ingestCommand runs the event ingest: one JetStream consumer per tenant
// account, connected with the tenant's ingest service credentials found in
// SHIELD_NATS_CREDS_DIR/<tenant-id>.creds. Tenants without credentials yet
// are skipped and picked up on the next rescan.
func ingestCommand(ctx context.Context, cfg app.Config, getenv func(string) string) error {
	url, dir := getenv("SHIELD_NATS_URL"), getenv("SHIELD_NATS_CREDS_DIR")
	if url == "" || dir == "" {
		return errors.New("missing required variable SHIELD_NATS_URL or SHIELD_NATS_CREDS_DIR")
	}
	db, err := openAppDB(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	links := &natsLinks{conns: map[string]*nats.Conn{}}
	ingest := &app.Ingest{Store: &postgres.EventStore{DB: db}}
	hb, err := heartbeatSettings(getenv)
	if err != nil {
		return err
	}
	control := &postgres.ControlStore{DB: db}
	mk := func(tenant string, nc *nats.Conn) *natsx.Responder {
		return &natsx.Responder{
			Conn: nc, Tenant: tenant,
			Heartbeats: &app.Heartbeats{Store: control, Now: time.Now, ServerIPs: hb.serverIPs},
			Policy:     &app.PolicyServer{Store: control},
		}
	}
	go superviseTenants(ctx, db, links, ingest, mk, url, dir)
	return serveHealth(ctx, cfg.ListenAddr, app.AllReady(dbPinger{db}, links))
}

func superviseTenants(ctx context.Context, db *sql.DB, links *natsLinks, h natsx.EventHandler, mk func(string, *nats.Conn) *natsx.Responder, url, dir string) {
	started := map[string]bool{}
	for {
		tenants, err := postgres.ListTenants(ctx, db)
		if err != nil {
			slog.Error("ingest: list tenants", "err", err)
		}
		for _, tenant := range tenants {
			creds := filepath.Join(dir, tenant+".creds")
			if started[tenant] {
				continue
			}
			if _, err := os.Stat(creds); err != nil {
				continue
			}
			nc, err := nats.Connect(url, nats.UserCredentials(creds), nats.MaxReconnects(-1), nats.Name("shield-ingest"))
			if err != nil {
				slog.Error("ingest: connect", "tenant", tenant, "err", err)
				continue
			}
			links.mu.Lock()
			links.conns[tenant] = nc
			links.mu.Unlock()
			started[tenant] = true
			runner := &natsx.IngestRunner{Conn: nc, Tenant: tenant, Handler: h, Delay: app.RetryDelay}
			go func() { _ = runner.Run(ctx) }()
			resp := mk(tenant, nc)
			if err := resp.Start(); err != nil {
				slog.Error("ingest: responders", "tenant", tenant, "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(tenantRescan):
		}
	}
}

type hbSettings struct {
	interval  time.Duration
	missLimit int
	serverIPs []string
}

// heartbeatSettings reads SHIELD_HEARTBEAT_SECONDS (default 15),
// SHIELD_HEARTBEAT_MISS_LIMIT (default 4) and SHIELD_PUBLIC_IPS.
func heartbeatSettings(getenv func(string) string) (hbSettings, error) {
	s := hbSettings{interval: 15 * time.Second, missLimit: app.DefaultHeartbeatMissLimit}
	if v := getenv("SHIELD_HEARTBEAT_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return s, errors.New("SHIELD_HEARTBEAT_SECONDS must be a positive number of seconds")
		}
		s.interval = time.Duration(n) * time.Second
	}
	if v := getenv("SHIELD_HEARTBEAT_MISS_LIMIT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return s, errors.New("SHIELD_HEARTBEAT_MISS_LIMIT must be a positive number")
		}
		s.missLimit = n
	}
	ips, err := app.ParseIPList(getenv("SHIELD_PUBLIC_IPS"))
	if err != nil {
		return s, fmt.Errorf("SHIELD_PUBLIC_IPS: %w", err)
	}
	s.serverIPs = ips
	return s, nil
}

// workerCommand runs the periodic jobs for every tenant and serves health.
func workerCommand(ctx context.Context, cfg app.Config, getenv func(string) string) error {
	hb, err := heartbeatSettings(getenv)
	if err != nil {
		return err
	}
	db, err := openAppDB(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	store := &postgres.ControlStore{DB: db}
	w := &app.Worker{
		Tenants:  func(ctx context.Context) ([]string, error) { return postgres.ListTenants(ctx, db) },
		Jobs:     []app.Job{app.HeartbeatLostJob(store, hb.interval, hb.missLimit)},
		Now:      time.Now,
		Interval: hb.interval,
	}
	go w.Run(ctx)
	return serveHealth(ctx, cfg.ListenAddr, dbPinger{db})
}
