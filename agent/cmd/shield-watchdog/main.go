//go:build windows

// Command shield-watchdog es el servicio ShieldWatchdog: cada 5 s consulta
// al SCM por ShieldAgent y, si lo encuentra parado (o borrado), lo
// reinicia y deja registrado lo que vio en
// C:\ProgramData\RansomwareShield\watchdog-events.jsonl para que el agente
// emita agent_tamper. ShieldAgent, a su vez, vigila a este servicio.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/logfile"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/tamperlog"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/svc"
	"github.com/rccollecting/ransomware-shield/agent/internal/app"
)

// version se fija con -ldflags "-X main.version=...".
var version = "dev"

func config(dataDir string, log *slog.Logger) app.WatchdogConfig {
	return app.WatchdogConfig{
		Services:     svc.SCM{},
		Uninstalling: svc.Uninstalling(dataDir),
		Recorder:     tamperlog.New(dataDir),
		Logger:       log,
		Interval:     app.WatchInterval,
		Grace:        90 * time.Second, // arranque del equipo: el SCM todavía no levantó al agente
	}
}

func main() {
	dataDir := svc.DataDir()
	if isSvc, err := svc.IsService(); err == nil && isSvc {
		log, closeLog := logfile.NewLogger(filepath.Join(svc.LogsDir(dataDir), "watchdog.log"), nil, slog.LevelInfo)
		defer closeLog()
		log.Info("ShieldWatchdog iniciado", "version", version)
		if err := svc.RunService(app.WatchdogServiceName, log, func(ctx context.Context) error {
			app.RunWatchdog(ctx, config(dataDir, log))
			return nil
		}); err != nil {
			log.Error("no se pudo correr como servicio", "err", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Println(version)
			return
		case "run":
			log, closeLog := logfile.NewLogger(filepath.Join(svc.LogsDir(dataDir), "watchdog-console.log"), os.Stderr, slog.LevelDebug)
			defer closeLog()
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
			defer stop()
			app.RunWatchdog(ctx, config(dataDir, log))
			return
		}
	}
	fmt.Fprintf(os.Stderr, "shield-watchdog %s: lo arranca el SCM como servicio %s.\nUso en consola (depuración): shield-watchdog run | version\n",
		version, app.WatchdogServiceName)
	os.Exit(2)
}
