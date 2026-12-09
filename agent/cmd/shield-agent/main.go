//go:build windows

// Command shield-agent es el agente Windows de Ransomware Shield (Entrega 1:
// SOLO modo sombra). Lanzado por el SCM corre como servicio ShieldAgent; si
// no, es la CLI de instalación y diagnóstico.
//
// No hay comando "update" ni nada que descargue y ejecute binarios (§18.6):
// actualizar es instalar un paquete nuevo.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/logfile"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/store"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/tamperlog"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/transport"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/dpapi"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/sensors"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/svc"
	"github.com/rccollecting/ransomware-shield/agent/internal/app"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

// version se fija con -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if isSvc, err := svc.IsService(); err == nil && isSvc {
		os.Exit(runAsService())
	}
	os.Exit(cli(os.Args[1:]))
}

const usageText = `shield-agent %s: agente de Ransomware Shield (Entrega 1, solo modo sombra)

Uso:
  shield-agent install --server-url https://app.dominio --token TOKEN [--server-ca-file ca.pem] [--ca-pin sha256:HEX]
      Copia los binarios a Program Files, crea C:\ProgramData\RansomwareShield
      con ACL SYSTEM + Administrators, enrola, registra y arranca ShieldAgent
      y ShieldWatchdog. Si ya estaba enrolado (datos conservados), no pide token.
  shield-agent enroll --server-url URL --token TOKEN [--server-ca-file f] [--ca-pin p] [--data-dir d]
      Solo enrola (no instala servicios).
  shield-agent uninstall [--keep-data]
      Para y borra los servicios, retira los canarios y borra los datos
      (salvo --keep-data, que conserva identidad, política y cola).
  shield-agent run [--data-dir d]
      Corre el agente en consola (depuración). Ctrl+C para salir.
  shield-agent status [--data-dir d] [--json]
      Identidad, política, último heartbeat, outbox, score y servicios.
  shield-agent version
`

func usage() { fmt.Fprintf(os.Stderr, usageText, version) }

func cli(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	var err error
	switch args[0] {
	case "install":
		err = cmdInstall(args[1:])
	case "enroll":
		err = cmdEnroll(args[1:])
	case "uninstall":
		err = cmdUninstall(args[1:])
	case "run":
		err = cmdRun(args[1:])
	case "status":
		err = cmdStatus(args[1:])
	case "version", "--version", "-v":
		fmt.Println(version)
		return 0
	case "help", "-h", "--help", "/?":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido %q\n\n", args[0])
		usage()
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 2
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

// ------------------------------------------------------------- servicio

func runAsService() int {
	dataDir := svc.DataDir()
	log, closeLog := logfile.NewLogger(filepath.Join(svc.LogsDir(dataDir), "agent.log"), nil, slog.LevelInfo)
	defer closeLog()
	err := svc.RunService(app.AgentServiceName, log, func(ctx context.Context) error {
		return runAgent(ctx, dataDir, log, true)
	})
	if err != nil {
		log.Error("no se pudo correr como servicio", "err", err)
		return 1
	}
	return 0
}

// runAgent arma los adaptadores reales y corre el agente.
func runAgent(ctx context.Context, dataDir string, log *slog.Logger, asService bool) error {
	db, err := store.Open(svc.DBPath(dataDir), store.Options{})
	if err != nil {
		return err
	}
	defer db.Close()
	cfg := app.Config{Version: version, DataDir: dataDir}
	deps := app.Deps{
		Store:     db,
		Protector: dpapi.Machine{},
		NewControlPlane: func(id ports.Identity) (ports.ControlPlane, error) {
			return transport.NewAgentClient(id.AgentsURL, transport.Options{
				Trust:     transport.TrustOptions{ServerCAPEM: []byte(id.ServerCAPEM), CAPin: id.CAPin},
				UserAgent: "shield-agent/" + version,
			})
		},
		BuildSensors: func(view ports.PolicyView) (app.SensorSet, error) {
			r, err := sensors.Build(sensors.Config{DataDir: dataDir, Policy: view, Logger: log, OwnPID: uint32(os.Getpid())})
			if err != nil {
				return app.SensorSet{}, err
			}
			return app.SensorSet{Sources: r.Sources, Enricher: r.Enricher,
				SkippedCanaryLocations: r.SkippedCanaryLocations, Close: r.Close}, nil
		},
		Host:        svc.Host(),
		Logger:      log,
		TamperInbox: tamperlog.New(dataDir),
	}
	if asService {
		// Vigilancia cruzada: el agente vigila al watchdog (y viceversa).
		cfg.PeerService, cfg.PeerGrace = app.WatchdogServiceName, 90*time.Second
		deps.Services, deps.Uninstalling = svc.SCM{}, svc.Uninstalling(dataDir)
	}
	return app.New(cfg, deps).Run(ctx)
}

// ------------------------------------------------------------------ CLI

type enrollFlags struct {
	serverURL, token, caFile, caPin string
}

func (e *enrollFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&e.serverURL, "server-url", "", "URL de la consola, por ejemplo https://app.dominio")
	fs.StringVar(&e.token, "token", "", "token de enrolamiento de un solo uso (o variable SHIELD_ENROLL_TOKEN)")
	fs.StringVar(&e.caFile, "server-ca-file", "", "CA adicional (PEM) para verificar al servidor (piloto autofirmado)")
	fs.StringVar(&e.caPin, "ca-pin", "", "pin del certificado del servidor: sha256:<hex del SPKI>")
}

func (e *enrollFlags) params() (app.EnrollParams, transport.TrustOptions, error) {
	if e.token == "" {
		e.token = os.Getenv("SHIELD_ENROLL_TOKEN")
	}
	if e.serverURL == "" || e.token == "" {
		return app.EnrollParams{}, transport.TrustOptions{}, errors.New("hacen falta --server-url y --token")
	}
	if _, err := transport.NormalizeBaseURL(e.serverURL); err != nil {
		return app.EnrollParams{}, transport.TrustOptions{}, err
	}
	if _, err := transport.ParsePin(e.caPin); err != nil {
		return app.EnrollParams{}, transport.TrustOptions{}, err
	}
	var ca []byte
	if e.caFile != "" {
		b, err := os.ReadFile(e.caFile)
		if err != nil {
			return app.EnrollParams{}, transport.TrustOptions{}, fmt.Errorf("leer --server-ca-file: %w", err)
		}
		ca = b
	}
	p := app.EnrollParams{ServerURL: e.serverURL, Token: e.token, ServerCAPEM: ca, CAPin: e.caPin, AgentVersion: version}
	return p, transport.TrustOptions{ServerCAPEM: ca, CAPin: e.caPin}, nil
}

// enroll abre la base y enrola. Devuelve (true, nil) si ya estaba enrolado.
func enroll(ctx context.Context, dataDir string, ef *enrollFlags, log *slog.Logger, allowExisting bool) (bool, error) {
	db, err := store.Open(svc.DBPath(dataDir), store.Options{})
	if err != nil {
		return false, err
	}
	defer db.Close()
	if id, ok, err := db.LoadIdentity(); err != nil {
		return false, err
	} else if ok {
		if allowExisting {
			log.Info("ya enrolado: se conserva la identidad", "agent_id", id.AgentID, "tenant_id", id.TenantID)
			return true, nil
		}
		return false, fmt.Errorf("%w como %s (tenant %s): para re-enrolar, desinstalá sin --keep-data", app.ErrAlreadyEnrolled, id.AgentID, id.TenantID)
	}
	p, trust, err := ef.params()
	if err != nil {
		return false, err
	}
	ec, err := transport.NewEnrollClient(p.ServerURL, transport.Options{Trust: trust, UserAgent: "shield-agent/" + version})
	if err != nil {
		return false, err
	}
	id, err := app.Enroll(ctx, p, app.EnrollDeps{Store: db, Protector: dpapi.Machine{}, Enroller: ec,
		Host: svc.Host(), Logger: log})
	if err != nil {
		return false, err
	}
	fmt.Printf("Enrolado: agente %s, tenant %s, canal %s\n", id.AgentID, id.TenantID, id.AgentsURL)
	return false, nil
}

func requireAdmin() error {
	if !svc.IsElevated() {
		return errors.New("este comando requiere una consola elevada (Administrador)")
	}
	return nil
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	var ef enrollFlags
	ef.register(fs)
	dataDir := fs.String("data-dir", svc.DataDir(), "carpeta de datos")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := svc.SecureDir(*dataDir, svc.DataDirSDDL); err != nil {
		return err
	}
	log, closeLog := logfile.NewLogger(filepath.Join(svc.LogsDir(*dataDir), "install.log"), os.Stderr, slog.LevelInfo)
	defer closeLog()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, err := enroll(ctx, *dataDir, &ef, log, false)
	return err
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	var ef enrollFlags
	ef.register(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	dataDir, binDir := svc.DataDir(), svc.BinDir()
	// Sin datos conservados hace falta enrolar: se validan los parámetros
	// antes de tocar el equipo.
	if _, err := os.Stat(svc.DBPath(dataDir)); err != nil {
		if _, _, err := ef.params(); err != nil {
			return err
		}
	}
	for _, name := range []string{app.AgentServiceName, app.WatchdogServiceName} {
		ok, err := svc.Exists(name)
		if err != nil {
			return err
		}
		if ok {
			return fmt.Errorf("el servicio %s ya existe: para actualizar corré `shield-agent uninstall --keep-data` y volvé a instalar", name)
		}
	}
	if err := svc.SecureDir(dataDir, svc.DataDirSDDL); err != nil {
		return err
	}
	_ = os.Remove(svc.MarkerPath(dataDir)) // marca vieja de una desinstalación con --keep-data
	log, closeLog := logfile.NewLogger(filepath.Join(svc.LogsDir(dataDir), "install.log"), os.Stderr, slog.LevelInfo)
	defer closeLog()

	// Binarios.
	if err := svc.SecureDir(binDir, svc.BinDirSDDL); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	srcDir := filepath.Dir(self)
	for _, exe := range []string{svc.AgentExe, svc.WatchdogExe} {
		src, dst := filepath.Join(srcDir, exe), filepath.Join(binDir, exe)
		if svc.SamePath(src, dst) {
			continue
		}
		if _, err := os.Stat(src); err != nil {
			return fmt.Errorf("falta %s junto a shield-agent.exe: %w", exe, err)
		}
		if err := svc.CopyFile(src, dst); err != nil {
			return fmt.Errorf("copiar %s: %w", exe, err)
		}
		log.Info("binario copiado", "destino", dst)
	}

	// Enrolamiento (si no hay identidad conservada).
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := enroll(ctx, dataDir, &ef, log, true); err != nil {
		return err
	}

	// Servicios.
	specs := []svc.Spec{
		{Name: app.AgentServiceName, DisplayName: "Ransomware Shield Agent",
			Description: "Detección de ransomware (Entrega 1: solo modo sombra).",
			ExePath:     filepath.Join(binDir, svc.AgentExe)},
		{Name: app.WatchdogServiceName, DisplayName: "Ransomware Shield Watchdog",
			Description: "Vigila y reinicia el servicio ShieldAgent.",
			ExePath:     filepath.Join(binDir, svc.WatchdogExe)},
	}
	var created []string
	rollback := func() {
		for _, n := range created {
			_ = svc.RestoreDACL(n)
			_ = svc.Stop(n, 15*time.Second)
			_ = svc.Delete(n)
		}
	}
	for _, sp := range specs {
		if err := svc.Create(sp); err != nil {
			rollback()
			return err
		}
		created = append(created, sp.Name)
		if err := svc.Harden(sp.Name); err != nil {
			rollback()
			return err
		}
	}
	for _, sp := range specs {
		if err := svc.Start(sp.Name); err != nil {
			rollback()
			return fmt.Errorf("arrancar %s: %w", sp.Name, err)
		}
		log.Info("servicio iniciado", "name", sp.Name)
	}
	fmt.Printf("Instalado. Binarios en %s, datos en %s. Modo: sombra (E1).\n", binDir, dataDir)
	return nil
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	keep := fs.Bool("keep-data", false, "conservar identidad, política y cola en C:\\ProgramData\\RansomwareShield")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireAdmin(); err != nil {
		return err
	}
	dataDir, binDir := svc.DataDir(), svc.BinDir()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	// 1) Marca para que ninguno de los dos reinicie al otro.
	if _, err := os.Stat(dataDir); err == nil {
		if err := os.WriteFile(svc.MarkerPath(dataDir), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600); err != nil {
			return fmt.Errorf("crear la marca de desinstalación: %w", err)
		}
	}
	// 2) Restaurar DACL, parar y borrar (watchdog primero).
	var errs []error
	for _, name := range []string{app.WatchdogServiceName, app.AgentServiceName} {
		ok, err := svc.Exists(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !ok {
			continue
		}
		if err := svc.RestoreDACL(name); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := svc.Stop(name, 30*time.Second); err != nil {
			errs = append(errs, err)
		}
		if err := svc.Delete(name); err != nil {
			errs = append(errs, err)
			continue
		}
		log.Info("servicio borrado", "name", name)
	}
	if len(errs) > 0 {
		return fmt.Errorf("no se pudieron quitar los servicios: %w", errors.Join(errs...))
	}
	// 3) Canarios.
	if err := sensors.Cleanup(dataDir); err != nil {
		log.Warn("no se pudieron retirar todos los canarios", "err", err)
	}
	// 4) Datos.
	if *keep {
		_ = os.Remove(svc.MarkerPath(dataDir))
		log.Info("datos conservados", "dir", dataDir)
	} else if err := removeAllRetry(dataDir, 15*time.Second); err != nil {
		log.Warn("no se pudieron borrar todos los datos", "dir", dataDir, "err", err)
	}
	// 5) Binarios (el que está corriendo se borra al reiniciar).
	pending := false
	for _, exe := range []string{svc.AgentExe, svc.WatchdogExe} {
		sched, err := svc.RemoveOrSchedule(filepath.Join(binDir, exe))
		if err != nil {
			log.Warn("no se pudo borrar el binario", "exe", exe, "err", err)
		}
		pending = pending || sched
	}
	if sched, err := svc.RemoveOrSchedule(binDir); err == nil && sched {
		pending = true
	}
	fmt.Println("Desinstalado.")
	if pending {
		fmt.Println("Algunos archivos en uso se borran en el próximo reinicio.")
	}
	return nil
}

func removeAllRetry(dir string, total time.Duration) error {
	deadline := time.Now().Add(total)
	for {
		err := os.RemoveAll(dir)
		if err == nil || time.Now().After(deadline) {
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	dataDir := fs.String("data-dir", svc.DataDir(), "carpeta de datos")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !svc.IsElevated() {
		fmt.Fprintln(os.Stderr, "aviso: sin elevación los sensores ETW y la base en ProgramData pueden fallar")
	}
	log, closeLog := logfile.NewLogger(filepath.Join(svc.LogsDir(*dataDir), "agent-console.log"), os.Stderr, slog.LevelDebug)
	defer closeLog()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return runAgent(ctx, *dataDir, log, false)
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dataDir := fs.String("data-dir", svc.DataDir(), "carpeta de datos")
	asJSON := fs.Bool("json", false, "salida JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return printStatus(os.Stdout, *dataDir, *asJSON)
}
