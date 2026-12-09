package app

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

// Nombres de los servicios (design §4.7).
const (
	AgentServiceName    = "ShieldAgent"
	WatchdogServiceName = "ShieldWatchdog"
)

// WatchInterval es la frecuencia de la vigilancia cruzada.
const WatchInterval = 5 * time.Second

// PeerWatcher vigila al otro servicio por SCM: si está parado lo arranca y
// reporta un TamperEvent; si fue borrado, lo reporta. No reinicia nada
// mientras exista la marca de desinstalación. Durante Grace (arranque del
// equipo) un peer parado se arranca sin reportarlo como manipulación.
type PeerWatcher struct {
	Peer         string
	Source       string // "agent" o "watchdog"
	Services     ports.ServiceController
	Uninstalling func() bool
	OnTamper     func(ports.TamperEvent)
	Clock        ports.Clock
	Logger       *slog.Logger
	Grace        time.Duration

	once    sync.Once
	started time.Time
	mu      sync.Mutex
	last    string
	status  string
}

func (w *PeerWatcher) init() {
	w.once.Do(func() {
		if w.Clock == nil {
			w.Clock = ports.SystemClock{}
		}
		if w.Logger == nil {
			w.Logger = slog.Default()
		}
		w.started = w.Clock.Now()
		w.status = "starting"
	})
}

// Check hace una ronda de vigilancia.
func (w *PeerWatcher) Check() {
	w.init()
	if w.Uninstalling != nil && w.Uninstalling() {
		w.setStatus("ok: desinstalación en curso, sin vigilancia")
		return
	}
	st, err := w.Services.State(w.Peer)
	if err != nil {
		w.setStatus("degraded: no se pudo consultar el SCM: " + err.Error())
		return
	}
	now := w.Clock.Now()
	inGrace := now.Sub(w.started) < w.Grace
	w.mu.Lock()
	prev := w.last
	w.last = st
	w.mu.Unlock()
	switch st {
	case "running":
		w.setStatus("ok")
	case "missing":
		w.setStatus("failed: el servicio " + w.Peer + " no existe")
		if prev != "missing" {
			w.tamper(now, "peer_missing", "el servicio fue borrado")
		}
	case "stopped":
		if !inGrace {
			w.tamper(now, "peer_stopped", "el servicio estaba parado: se reinicia")
		}
		if err := w.Services.Start(w.Peer); err != nil {
			w.setStatus("degraded: no se pudo reiniciar " + w.Peer + ": " + err.Error())
			w.Logger.Error("no se pudo reiniciar el servicio vigilado", "peer", w.Peer, "err", err)
			return
		}
		w.setStatus("ok: reiniciado")
		w.Logger.Warn("servicio vigilado reiniciado", "peer", w.Peer, "grace", inGrace)
	default:
		w.setStatus("ok: " + st)
	}
}

func (w *PeerWatcher) tamper(now time.Time, what, detail string) {
	ev := ports.TamperEvent{TS: now, Source: w.Source, What: what, Peer: w.Peer, Detail: detail}
	w.Logger.Warn("posible manipulación", "what", what, "peer", w.Peer, "detail", detail)
	if w.OnTamper != nil {
		w.OnTamper(ev)
	}
}

func (w *PeerWatcher) setStatus(s string) {
	w.mu.Lock()
	w.status = s
	w.mu.Unlock()
}

// Status devuelve el estado para el heartbeat.
func (w *PeerWatcher) Status() string {
	w.init()
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

// Run vigila cada every hasta que ctx se cancela.
func (w *PeerWatcher) Run(ctx context.Context, every time.Duration) {
	w.init()
	t := time.NewTicker(every)
	defer t.Stop()
	w.Check()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Check()
		}
	}
}

// WatchdogConfig configura el proceso ShieldWatchdog.
type WatchdogConfig struct {
	Services     ports.ServiceController
	Uninstalling func() bool
	Recorder     ports.TamperRecorder
	Clock        ports.Clock
	Logger       *slog.Logger
	Interval     time.Duration
	Grace        time.Duration
}

// RunWatchdog vigila a ShieldAgent: si lo encuentra parado lo reinicia y
// deja registrado lo que vio para que el agente emita agent_tamper.
func RunWatchdog(ctx context.Context, c WatchdogConfig) {
	if c.Interval <= 0 {
		c.Interval = WatchInterval
	}
	log := c.Logger
	if log == nil {
		log = slog.Default()
	}
	w := &PeerWatcher{
		Peer: AgentServiceName, Source: "watchdog", Services: c.Services,
		Uninstalling: c.Uninstalling, Clock: c.Clock, Logger: log, Grace: c.Grace,
		OnTamper: func(ev ports.TamperEvent) {
			if c.Recorder == nil {
				return
			}
			if err := c.Recorder.Record(ev); err != nil {
				log.Error("no se pudo registrar el evento de manipulación", "err", err)
			}
		},
	}
	log.Info("watchdog iniciado", "vigila", AgentServiceName, "cada", c.Interval)
	w.Run(ctx, c.Interval)
	log.Info("watchdog detenido")
}
