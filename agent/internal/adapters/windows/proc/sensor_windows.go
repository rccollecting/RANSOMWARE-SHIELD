//go:build windows

package proc

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/etw"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// ProcessCache es lo que el sensor le avisa al enriquecedor.
type ProcessCache interface {
	Prime(pid uint32, image string)
	Exited(pid uint32)
}

// Config del sensor de procesos.
type Config struct {
	OwnPID uint32
	Logger *slog.Logger
	// Cache se alimenta en cada inicio y fin de proceso (opcional).
	Cache ProcessCache
	// ReadCmdLine permite reemplazar NtQueryInformationProcess en tests.
	ReadCmdLine func(pid uint32) (string, error)
}

// Sensor emite shadow_copy_delete_cmd, bcdedit_recovery_disabled y
// backup_catalog_delete_cmd a partir de los inicios de proceso.
type Sensor struct {
	cfg     Config
	hub     *etw.Hub
	ch      <-chan etw.ProcessEvent
	tracker *Tracker
	log     *slog.Logger
}

// New crea el sensor y se suscribe al hub.
func New(hub *etw.Hub, cfg Config) *Sensor {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ReadCmdLine == nil {
		cfg.ReadCmdLine = ReadCommandLine
	}
	return &Sensor{
		cfg:     cfg,
		hub:     hub,
		ch:      hub.SubscribeProcesses(4096),
		tracker: NewTracker(cfg.OwnPID),
		log:     cfg.Logger.With("sensor", "proc"),
	}
}

// Name implementa ports.SignalSource.
func (s *Sensor) Name() string { return "proc" }

// Status implementa ports.SignalSource.
func (s *Sensor) Status() string {
	if s.hub.Healthy() {
		// Sin eventos MOF (sin slot de system logger) la línea de comandos
		// sale solo de NtQueryInformationProcess y un proceso muy corto
		// puede escaparse; igual el sensor funciona.
		return "ok"
	}
	hs := s.hub.Status()
	if strings.HasPrefix(hs, "failed") {
		return "failed: sesión ETW no disponible (" + hs + ")"
	}
	if hs == "starting" {
		return "starting"
	}
	return "degraded: sesión ETW no disponible (" + hs + ")"
}

// AttributeService expone la atribución de servicios para la fuente SCM.
func (s *Sensor) AttributeService(service string, at time.Time) (uint32, bool) {
	return s.tracker.AttributeService(service, at)
}

type pending struct {
	ev       etw.ProcessEvent
	image    string
	deadline time.Time
}

// Run consume inicios de proceso hasta que ctx se cancela.
func (s *Sensor) Run(ctx context.Context, out chan<- shieldv1.Signal) error {
	devs := etw.LoadDeviceMap()
	waiting := map[uint32]pending{}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastGC := time.Now()
	emit := func(sig shieldv1.Signal) bool {
		s.log.Info("comando de sabotaje", "type", sig.Type, "pid", sig.PID, "rule", sig.Detail["rule"])
		select {
		case out <- sig:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-tick.C:
			for pid, p := range waiting {
				if now.After(p.deadline) {
					// Proceso corto y sin evento MOF: no hay línea de comandos.
					s.log.Debug("proceso corto sin línea de comandos", "pid", pid, "image", p.image)
					delete(waiting, pid)
				}
			}
			if now.Sub(lastGC) > time.Minute {
				s.tracker.GC(now)
				devs = etw.LoadDeviceMap()
				lastGC = now
			}
		case ev := <-s.ch:
			if !ev.Start {
				s.tracker.Exited(ev.PID)
				if s.cfg.Cache != nil {
					s.cfg.Cache.Exited(ev.PID)
				}
				continue
			}
			if ev.Rundown {
				continue // los ya vivos los prima Build al iniciar
			}
			image := devs.ToDOS(ev.Image)
			if ev.Source == "kernel-process" && s.cfg.Cache != nil {
				// Todos (también los hijos del agente): una señal de archivos
				// puede llegar cuando el proceso ya terminó.
				s.cfg.Cache.Prime(ev.PID, image)
			}
			if s.tracker.OwnTree(ev.PID, ev.PPID) {
				continue // los hijos del agente no se evalúan
			}
			start := ev.CreateTime
			if start.IsZero() {
				start = ev.TS
			}
			if s.tracker.Evaluated(ev.PID, start) {
				delete(waiting, ev.PID)
				continue
			}
			cmd, src := ev.CmdLine, ev.Source
			if ev.Source == "kernel-process" {
				c, err := s.cfg.ReadCmdLine(ev.PID)
				if err != nil {
					// Ya terminó: esperamos el evento MOF (si el system
					// logger está activo) hasta 3 s.
					waiting[ev.PID] = pending{ev: ev, image: image, deadline: time.Now().Add(3 * time.Second)}
					continue
				}
				cmd, src = c, "ntquery"
			}
			if p, ok := waiting[ev.PID]; ok && !strings.Contains(image, `\`) {
				image = p.image // el MOF solo trae el nombre corto
			}
			delete(waiting, ev.PID)
			s.tracker.MarkEvaluated(ev.PID, start)
			s.tracker.Remember(ev.PID, cmd, ev.TS)
			m, ok := MatchCommandLine(image, cmd)
			if !ok {
				continue
			}
			sig := shieldv1.Signal{
				TS:   ev.TS,
				Type: m.Type,
				PID:  ev.PID,
				Detail: map[string]string{
					"rule":       m.Rule,
					"cmdline":    truncate(cmd, 2048),
					"source":     src,
					"parent_pid": strconv.FormatUint(uint64(ev.PPID), 10),
				},
			}
			if !emit(sig) {
				return nil
			}
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
