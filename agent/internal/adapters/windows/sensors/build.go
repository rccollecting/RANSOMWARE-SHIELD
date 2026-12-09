//go:build windows

package sensors

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/canary"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/enrich"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/etw"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/evtlog"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/filemon"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/proc"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/vss"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Overrides son ajustes opcionales para tests y diagnóstico. Viven acá (y
// no en Config) para no cambiar el contrato con el núcleo.
type Overrides struct {
	// SessionName reemplaza "RansomwareShield-RT" (tests en paralelo).
	SessionName string
	// DisableSystemLogger no pide los eventos MOF de procesos.
	DisableSystemLogger bool
	// CanaryDiscover reemplaza el inventario de ubicaciones (perfiles,
	// volúmenes, shares): los tests ponen canarios solo en carpetas propias.
	CanaryDiscover func() (canary.Inventory, error)
	// DisableSyncDetection apaga la detección de carpetas sincronizadas.
	DisableSyncDetection bool
	// EphemeralCanaries hace que Close borre los canarios.
	EphemeralCanaries bool
	// DefenderChannel apunta la fuente de Defender a otro canal.
	DefenderChannel string
	// Sin estos sensores (tests).
	DisableVSS, DisableEventLog bool
}

// Build arma todos los sensores Windows. Un sensor que falla no frena a los
// demás: queda con Status "failed: <motivo>".
func Build(cfg Config) (Result, error) { return BuildWith(cfg, Overrides{}) }

// BuildWith es Build con ajustes.
func BuildWith(cfg Config, ov Overrides) (Result, error) {
	if cfg.DataDir == "" {
		return Result{}, errors.New("sensors: falta DataDir")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	policy := func() shieldv1.CanaryPolicy {
		if cfg.Policy == nil {
			return shieldv1.DefaultPolicy().Canaries
		}
		return cfg.Policy.Canaries()
	}

	enr := enrich.NewWindows(enrich.Config{})
	hub := etw.NewHub(etw.HubConfig{
		SessionName: ov.SessionName, OwnPID: cfg.OwnPID, Logger: log,
		SystemLogger: !ov.DisableSystemLogger,
	})
	sources := []ports.SignalSource{hub}
	sources = append(sources, filemon.New(hub, filemon.DefaultConfig(), log))
	pr := proc.New(hub, proc.Config{OwnPID: cfg.OwnPID, Logger: log, Cache: enr})
	sources = append(sources, pr)

	skipped := func() []string { return nil }
	var can *canary.Sensor
	c, err := canary.New(canary.Config{
		DataDir: cfg.DataDir, Policy: policy, OwnPID: cfg.OwnPID, Logger: log, Hub: hub,
		Discover: ov.CanaryDiscover, DisableSyncDetection: ov.DisableSyncDetection, Ephemeral: ov.EphemeralCanaries,
	})
	if err != nil {
		sources = append(sources, failed("canary", err))
	} else {
		can = c
		sources = append(sources, c)
		skipped = c.Skipped
	}
	if !ov.DisableVSS {
		sources = append(sources, vss.New(30*time.Second, log))
	}
	if !ov.DisableEventLog {
		sources = append(sources,
			evtlog.NewDefender(evtlog.DefenderConfig{Logger: log, ResolvePID: enrich.FindPIDByImage, Channel: ov.DefenderChannel}),
			evtlog.NewSCM(evtlog.SCMConfig{Logger: log, Attribute: pr.AttributeService}),
		)
	}
	// Hash y firmante de los procesos ya vivos, en segundo plano.
	go func() {
		start := time.Now()
		n := enr.PrimeRunning()
		log.Debug("enriquecedor: procesos vivos encolados", "n", n, "dur", time.Since(start))
	}()

	return Result{
		Sources:                sources,
		Enricher:               enr,
		SkippedCanaryLocations: skipped,
		Close: func() error {
			var errs []error
			if err := hub.Close(); err != nil {
				errs = append(errs, err)
			}
			if can != nil {
				if err := can.Close(); err != nil {
					errs = append(errs, err)
				}
			}
			enr.Close()
			return errors.Join(errs...)
		},
	}, nil
}

// Cleanup borra los canarios colocados según el estado guardado en dataDir.
// Lo llama la desinstalación (con el servicio detenido).
func Cleanup(dataDir string) error { return canary.Cleanup(dataDir) }

// failedSource es un sensor que no pudo crearse: informa por qué y no
// emite nada.
type failedSource struct {
	name   string
	status string
}

func failed(name string, err error) ports.SignalSource {
	return &failedSource{name: name, status: "failed: " + err.Error()}
}

func (f *failedSource) Name() string   { return f.name }
func (f *failedSource) Status() string { return f.status }
func (f *failedSource) Run(ctx context.Context, _ chan<- shieldv1.Signal) error {
	<-ctx.Done()
	return nil
}
