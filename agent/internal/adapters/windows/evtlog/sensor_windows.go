//go:build windows

package evtlog

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Source es un SignalSource sobre una suscripción al Event Log.
type Source struct {
	name     string
	channel  string
	query    string
	mapper   func(Event) (shieldv1.Signal, bool)
	missing  string // status si el canal no existe
	retry    time.Duration
	log      *slog.Logger
	status   atomic.Value
	received atomic.Uint64
}

func newSource(name, channel, query, missing string, logger *slog.Logger, mapper func(Event) (shieldv1.Signal, bool)) *Source {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Source{name: name, channel: channel, query: query, mapper: mapper, missing: missing, retry: 5 * time.Minute, log: logger.With("sensor", name)}
	s.status.Store("starting")
	return s
}

// DefenderConfig configura la fuente de Defender.
type DefenderConfig struct {
	Logger *slog.Logger
	// ResolvePID busca el PID de un proceso vivo por su imagen (1116 y
	// 1123 traen la imagen pero no el PID). Opcional.
	ResolvePID func(image string) uint32
	// Channel permite apuntar a otro canal en tests.
	Channel string
}

// NewDefender crea la fuente de Defender (1116/1117/1123/1124/5001/5007).
// Si el canal no existe la fuente sigue en "degraded: Defender no
// disponible" y reintenta cada 5 min; los demás sensores no se enteran.
func NewDefender(cfg DefenderConfig) *Source {
	ch := cfg.Channel
	if ch == "" {
		ch = DefenderChannel
	}
	seen := newRecentSet(256)
	return newSource("defender", ch, DefenderQuery, "degraded: Defender no disponible", cfg.Logger, func(e Event) (shieldv1.Signal, bool) {
		sig, ok := DefenderSignal(e)
		if !ok {
			return sig, false
		}
		// 1116 (detección) y 1117 (acción) comparten Detection ID: una señal.
		if id := sig.Detail["detection_id"]; id != "" && !seen.add(id) {
			return sig, false
		}
		if sig.PID == 0 && cfg.ResolvePID != nil {
			if img := sig.Detail["process_image"]; img != "" {
				sig.PID = cfg.ResolvePID(img)
			}
		}
		return sig, true
	})
}

// SCMConfig configura la fuente del Service Control Manager.
type SCMConfig struct {
	Logger *slog.Logger
	Lists  ServiceLists
	// Attribute busca el PID que pidió el cambio (ver proc.Sensor).
	Attribute func(service string, at time.Time) (uint32, bool)
}

// NewSCM crea la fuente de eventos 7036/7040/7045.
func NewSCM(cfg SCMConfig) *Source {
	lists := cfg.Lists
	if len(lists.Backup) == 0 && len(lists.AV) == 0 {
		lists = DefaultServiceLists()
	}
	deps := SCMDeps{StartType: ServiceStartType, Attribute: cfg.Attribute}
	return newSource("scm", SystemChannel, SCMQuery, "failed: canal System no disponible", cfg.Logger, func(e Event) (shieldv1.Signal, bool) {
		return SCMSignal(e, lists, deps)
	})
}

// Name implementa ports.SignalSource.
func (s *Source) Name() string { return s.name }

// Status implementa ports.SignalSource.
func (s *Source) Status() string { return s.status.Load().(string) }

// Received cuenta eventos leídos (tests y métricas).
func (s *Source) Received() uint64 { return s.received.Load() }

// Run se suscribe y manda señales hasta que ctx se cancela.
func (s *Source) Run(ctx context.Context, out chan<- shieldv1.Signal) error {
	for ctx.Err() == nil {
		sub, err := subscribe(s.channel, s.query)
		if err != nil {
			if errors.Is(err, ErrChannelMissing) {
				s.status.Store(s.missing)
			} else {
				s.status.Store("degraded: " + err.Error())
			}
			s.log.Warn("no se pudo suscribir al Event Log", "channel", s.channel, "err", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(s.retry):
			}
			continue
		}
		s.status.Store("ok")
		err = s.loop(ctx, sub, out)
		sub.close()
		if err != nil && ctx.Err() == nil {
			s.status.Store("degraded: " + err.Error())
			s.log.Warn("suscripción al Event Log cortada; se reintenta", "channel", s.channel, "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
		}
	}
	return nil
}

func (s *Source) loop(ctx context.Context, sub *subscription, out chan<- shieldv1.Signal) error {
	// La señal arranca activa: la primera vuelta lee sin esperar.
	for {
		if ctx.Err() != nil {
			return nil
		}
		if !sub.wait(1000) {
			continue
		}
		var sigs []shieldv1.Signal
		err := sub.drain(func(x string) {
			s.received.Add(1)
			ev, err := ParseXML([]byte(x))
			if err != nil {
				s.log.Debug("evento ilegible", "err", err)
				return
			}
			if sig, ok := s.mapper(ev); ok {
				sigs = append(sigs, sig)
			}
		})
		for _, sig := range sigs {
			s.log.Info("señal del Event Log", "type", sig.Type, "pid", sig.PID, "detail", sig.Detail)
			select {
			case out <- sig:
			case <-ctx.Done():
				return nil
			}
		}
		if err != nil {
			return err
		}
	}
}

// recentSet recuerda las últimas n claves.
type recentSet struct {
	order []string
	set   map[string]bool
	n     int
}

func newRecentSet(n int) *recentSet { return &recentSet{set: map[string]bool{}, n: n} }

// add devuelve false si la clave ya estaba.
func (r *recentSet) add(k string) bool {
	if r.set[k] {
		return false
	}
	r.set[k] = true
	r.order = append(r.order, k)
	if len(r.order) > r.n {
		delete(r.set, r.order[0])
		r.order = r.order[1:]
	}
	return true
}
