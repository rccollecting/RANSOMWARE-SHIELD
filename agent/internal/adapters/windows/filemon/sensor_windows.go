//go:build windows

package filemon

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/etw"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Sensor es el SignalSource de actividad de archivos. Consume los
// FileEvent del hub ETW (Kernel-File) y los agrega por PID.
type Sensor struct {
	hub *etw.Hub
	ch  <-chan etw.FileEvent
	agg *Aggregator
	log *slog.Logger
}

// New crea el sensor y se suscribe al hub (antes de que el hub arranque).
func New(hub *etw.Hub, cfg Config, logger *slog.Logger) *Sensor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Sensor{
		hub: hub,
		ch:  hub.SubscribeFiles(16384),
		agg: NewAggregator(cfg),
		log: logger.With("sensor", "filemon"),
	}
}

// Name implementa ports.SignalSource.
func (s *Sensor) Name() string { return "filemon" }

// Status implementa ports.SignalSource: depende de la sesión ETW.
func (s *Sensor) Status() string {
	if s.hub.Healthy() {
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

// Run consume eventos hasta que ctx se cancela.
func (s *Sensor) Run(ctx context.Context, out chan<- shieldv1.Signal) error {
	devs := etw.LoadDeviceMap()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	refresh := time.NewTicker(5 * time.Minute)
	defer refresh.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-refresh.C:
			devs = etw.LoadDeviceMap()
		case now := <-tick.C:
			s.agg.Tick(now)
		case fe := <-s.ch:
			var op Op
			switch fe.Op {
			case etw.OpWrite:
				op = OpWrite
			case etw.OpRename:
				op = OpRename
			case etw.OpCreateNew:
				op = OpCreateNew
			default:
				continue
			}
			for _, f := range s.agg.Add(Event{PID: fe.PID, TS: fe.TS, Op: op, Path: fe.Path, NewPath: fe.NewPath}) {
				sig := f.Signal()
				sig.Path = devs.ToDOS(sig.Path)
				s.log.Info("señal de actividad de archivos", "type", sig.Type, "pid", sig.PID, "path", sig.Path)
				select {
				case out <- sig:
				case <-ctx.Done():
					return nil
				}
			}
		}
	}
}
