package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/adapters/cryptox"
	"github.com/rccollecting/ransomware-shield/server/internal/adapters/pki"
	"github.com/rccollecting/ransomware-shield/server/internal/adapters/postgres"
	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// PKIKeyAAD ata la clave cifrada de la CA emisora a su fila.
const PKIKeyAAD = "pki:" + postgres.PKIName

// env es la configuración cargada con su logger.
type env struct {
	cfg     app.Config
	log     *slog.Logger
	logFile *os.File
}

func (e *env) close() {
	if e.logFile != nil {
		_ = e.logFile.Close()
	}
}

// loadEnv aplica --env-file, lee y valida la configuración, arma el logger y
// rechaza secretos en variables de entorno (producción).
func loadEnv(envFile string, stderr io.Writer, reqs ...app.Requirement) (*env, error) {
	if envFile != "" {
		if err := app.ApplyEnvFile(envFile); err != nil {
			return nil, err
		}
	}
	cfg, err := app.LoadConfig(os.Getenv)
	if err != nil {
		return nil, err
	}
	if err := cfg.Require(reqs...); err != nil {
		return nil, err
	}
	e := &env{cfg: cfg}
	var out io.Writer = stderr
	if cfg.LogFile != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.LogFile), 0o750); err != nil {
			return nil, fmt.Errorf("SHIELD_LOG_FILE: %w", err)
		}
		f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			return nil, fmt.Errorf("SHIELD_LOG_FILE: no se pudo abrir %q: %w", cfg.LogFile, err)
		}
		e.logFile = f
		out = f
	}
	lvl := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}[cfg.LogLevel]
	e.log = slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: lvl})).With("svc", "shieldd")
	if err := app.CheckSecretEnv(cfg, os.Getenv, e.log); err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}

func (e *env) sealer() (*cryptox.Sealer, error) {
	raw, err := app.ReadSecret(e.cfg, "SHIELD_MASTER_KEY_FILE", e.cfg.MasterKeyFile, e.log)
	if err != nil {
		return nil, err
	}
	key, err := cryptox.ParseMasterKey(raw)
	if err != nil {
		return nil, fmt.Errorf("SHIELD_MASTER_KEY_FILE: %w", err)
	}
	return cryptox.NewSealer(key)
}

func (e *env) dbParams(owner bool) (postgres.ConnParams, error) {
	p := postgres.ConnParams{Host: e.cfg.DB.Host, Port: e.cfg.DB.Port, Database: e.cfg.DB.Name, SSLMode: e.cfg.DB.SSLMode}
	var pw []byte
	var err error
	if owner {
		p.User = e.cfg.DB.OwnerUser
		pw, err = app.ReadSecret(e.cfg, "POSTGRES_PASSWORD_FILE", e.cfg.DB.OwnerPasswordFile, e.log)
	} else {
		p.User = postgres.AppRole
		pw, err = app.ReadSecret(e.cfg, "SHIELD_DB_APP_PASSWORD_FILE", e.cfg.DB.AppPasswordFile, e.log)
	}
	if err != nil {
		return p, err
	}
	p.Password = string(pw)
	return p, nil
}

// openApp abre el pool como shield_app.
func (e *env) openApp(ctx context.Context) (*postgres.DB, error) {
	p, err := e.dbParams(false)
	if err != nil {
		return nil, err
	}
	db, err := postgres.Open(ctx, p.DSN())
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := db.Ping(pctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("no se pudo conectar a la base como %s: %v (¿corriste `shieldd migrate`?)", p.String(), err)
	}
	return db, nil
}

// loadCA arma la CA emisora desde la base. Devuelve nil (sin error) si la
// PKI no está inicializada: el enrolamiento y el canal de agentes responden
// 503 hasta que se corra `shieldd pki init`.
func loadCA(ctx context.Context, db *postgres.DB, sealer ports.Sealer, log *slog.Logger) (*pki.CA, error) {
	rec, err := db.LoadPKI(ctx)
	if domain.IsNotFound(err) {
		log.Warn("la PKI de agentes no está inicializada: corré `shieldd pki init`")
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("no se pudo leer la PKI: %w", err)
	}
	keyPEM, err := sealer.Open(rec.IssuingKeyEnc, PKIKeyAAD)
	if err != nil {
		return nil, fmt.Errorf("no se pudo descifrar la clave de la CA emisora (¿master key distinta?): %w", err)
	}
	key, err := pki.ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	return pki.NewCA([]byte(rec.RootCertPEM), []byte(rec.IssuingCertPEM), key)
}

func (e *env) services(db *postgres.DB, sealer ports.Sealer, ca ports.CertAuthority) *app.Services {
	set := app.Settings{Dev: e.cfg.IsDev(), HeartbeatSeconds: e.cfg.HeartbeatSeconds, PublicIPs: e.cfg.PublicIPs,
		AgentsURL: e.cfg.EffectiveAgentsURL()}
	return app.NewServices(set, db, ports.SystemClock{}, sealer, cryptox.NewHasher(cryptox.DefaultArgon2), ca, e.log)
}
