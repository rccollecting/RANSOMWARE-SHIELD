//go:build windows

package etw

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// DefaultSessionName es la sesión en tiempo real del agente (design §4.2).
const DefaultSessionName = "RansomwareShield-RT"

var (
	guidKernelFile    = windows.GUID{Data1: 0xEDD08927, Data2: 0x9CC4, Data3: 0x4E65, Data4: [8]byte{0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}}
	guidKernelProcess = windows.GUID{Data1: 0x22FB2CD6, Data2: 0x0E7B, Data3: 0x422B, Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}
	guidMOFProcess    = windows.GUID{Data1: 0x3D6FA8D0, Data2: 0xFE05, Data3: 0x11D0, Data4: [8]byte{0x9D, 0xDA, 0x00, 0xC0, 0x4F, 0xD7, 0xBA, 0x7C}}
)

// ProcessEvent es un inicio o fin de proceso visto por ETW.
type ProcessEvent struct {
	ProcessRecord
	TS time.Time
	// Source: "kernel-process" (Microsoft-Windows-Kernel-Process, sin línea
	// de comandos) o "kernel-mof" (system logger, con línea de comandos).
	Source string
}

// HubConfig configura la sesión compartida.
type HubConfig struct {
	SessionName string
	OwnPID      uint32
	Logger      *slog.Logger
	// SystemLogger pide además los eventos MOF de procesos del kernel (con
	// línea de comandos, sin carrera con procesos cortos). Si Windows no da
	// un slot de system logger, la sesión sigue sin ellos.
	SystemLogger bool
	// SilenceRestart: si no llega ningún evento de Kernel-File en este
	// tiempo, se recrea la sesión (proveedor deshabilitado por terceros).
	SilenceRestart time.Duration
	// HealthEvery es cada cuánto se consulta que la sesión siga viva.
	HealthEvery time.Duration
	// Flush es el FlushTimer de la sesión (1 s por defecto). Por debajo de
	// 1 s usa el timer en milisegundos de Windows 8+.
	Flush time.Duration
}

// Hub es la sesión ETW compartida por los sensores: una sola sesión, un
// solo consumidor, y reparto a suscriptores por canales con buffer. Además
// es un SignalSource ("etw") que emite agent_tamper cuando la sesión muere.
type Hub struct {
	cfg      HubConfig
	log      *slog.Logger
	mu       sync.Mutex
	fileSubs []chan FileEvent
	procSubs []chan ProcessEvent
	sess     *Session
	status   atomic.Value // string
	healthy  atomic.Bool
	lastFile atomic.Int64
	dropped  atomic.Uint64
	restarts atomic.Uint64
	sysLog   atomic.Bool
	closed   atomic.Bool

	// Solo del hilo de ProcessTrace.
	schemas *SchemaCache
	tracker *FileTracker
}

// NewHub crea el hub. Los suscriptores se registran antes de Run.
func NewHub(cfg HubConfig) *Hub {
	if cfg.SessionName == "" {
		cfg.SessionName = DefaultSessionName
	}
	if cfg.SilenceRestart == 0 {
		cfg.SilenceRestart = 5 * time.Minute
	}
	if cfg.HealthEvery == 0 {
		cfg.HealthEvery = 10 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	h := &Hub{cfg: cfg, log: cfg.Logger.With("sensor", "etw"), schemas: NewSchemaCache(), tracker: NewFileTracker(0, 0)}
	h.tracker.IgnorePID = cfg.OwnPID
	h.status.Store("starting")
	return h
}

// SubscribeFiles devuelve un canal con las operaciones de archivo.
func (h *Hub) SubscribeFiles(buf int) <-chan FileEvent {
	ch := make(chan FileEvent, buf)
	h.mu.Lock()
	h.fileSubs = append(h.fileSubs, ch)
	h.mu.Unlock()
	return ch
}

// SubscribeProcesses devuelve un canal con inicios y fines de proceso.
func (h *Hub) SubscribeProcesses(buf int) <-chan ProcessEvent {
	ch := make(chan ProcessEvent, buf)
	h.mu.Lock()
	h.procSubs = append(h.procSubs, ch)
	h.mu.Unlock()
	return ch
}

// Name implementa ports.SignalSource.
func (h *Hub) Name() string { return "etw" }

// Status implementa ports.SignalSource.
func (h *Hub) Status() string { return h.status.Load().(string) }

// Healthy informa si la sesión está corriendo.
func (h *Hub) Healthy() bool { return h.healthy.Load() }

// SystemLoggerActive informa si llegan los eventos MOF de procesos.
func (h *Hub) SystemLoggerActive() bool { return h.sysLog.Load() }

// Stats devuelve eventos descartados por suscriptores lentos y reinicios.
func (h *Hub) Stats() (dropped, restarts uint64) { return h.dropped.Load(), h.restarts.Load() }

func (h *Hub) handle(r Record) {
	prov := r.Provider()
	switch prov {
	case guidKernelFile:
		h.lastFile.Store(time.Now().UnixNano())
		id := r.ID()
		l := h.schemas.Layout(r)
		rec, ok := DecodeKernelFile(id, l, r.PointerSize(), r.Data(), id != KFWrite)
		if !ok {
			return
		}
		ev, emit := h.tracker.Handle(r.PID(), r.Time(), rec)
		if !emit {
			return
		}
		for _, ch := range h.fileSubs {
			select {
			case ch <- ev:
			default:
				h.dropped.Add(1)
			}
		}
	case guidKernelProcess:
		l := h.schemas.Layout(r)
		rec, ok := DecodeKernelProcess(r.ID(), l, r.PointerSize(), r.Data())
		if !ok {
			return
		}
		h.sendProc(ProcessEvent{ProcessRecord: rec, TS: r.Time(), Source: "kernel-process"})
	case guidMOFProcess:
		if !r.Classic() {
			return
		}
		h.sysLog.Store(true)
		l := h.schemas.Layout(r)
		rec, ok := DecodeMOFProcess(r.Opcode(), l, r.PointerSize(), r.Data())
		if !ok {
			return
		}
		h.sendProc(ProcessEvent{ProcessRecord: rec, TS: r.Time(), Source: "kernel-mof"})
	}
}

func (h *Hub) sendProc(ev ProcessEvent) {
	for _, ch := range h.procSubs {
		select {
		case ch <- ev:
		default:
			h.dropped.Add(1)
		}
	}
}

func (h *Hub) sessionConfig(systemLogger bool) SessionConfig {
	cfg := SessionConfig{
		Name:         h.cfg.SessionName,
		BufferSizeKB: 64,
		MinBuffers:   8,
		MaxBuffers:   64,
		FlushSeconds: 1,
	}
	if f := h.cfg.Flush; f > 0 {
		if f%time.Second == 0 {
			cfg.FlushSeconds = uint32(f / time.Second)
		} else {
			cfg.FlushMillis = uint32(f / time.Millisecond)
		}
	}
	h.mu.Lock()
	wantFiles, wantProcs := len(h.fileSubs) > 0, len(h.procSubs) > 0
	h.mu.Unlock()
	if wantFiles {
		cfg.Providers = append(cfg.Providers, ProviderSpec{GUID: guidKernelFile, Level: 4, MatchAny: KFMatchAny, EventIDs: KFEventIDs})
	}
	if wantProcs {
		cfg.Providers = append(cfg.Providers, ProviderSpec{GUID: guidKernelProcess, Level: 4, MatchAny: KPKeywordProcess, EventIDs: []uint16{KPProcessStart, KPProcessStop}})
		if systemLogger {
			cfg.KernelFlags = KernelFlagProcess
		}
	}
	return cfg
}

func (h *Hub) start() (*Session, error) {
	s, err := StartSession(h.sessionConfig(h.cfg.SystemLogger), h.handle)
	if err != nil && h.cfg.SystemLogger {
		// Sin slot de system logger (hay un máximo por sistema): seguimos
		// solo con los proveedores manifestados.
		h.log.Warn("sesión ETW sin system logger", "err", err)
		s, err = StartSession(h.sessionConfig(false), h.handle)
	}
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	h.sess = s
	h.mu.Unlock()
	h.lastFile.Store(time.Now().UnixNano())
	return s, nil
}

// Run arranca la sesión y la mantiene viva hasta que ctx se cancela. Si la
// sesión muere (alguien la paró), la recrea y emite agent_tamper.
func (h *Hub) Run(ctx context.Context, out chan<- shieldv1.Signal) error {
	backoff := time.Second
	started := false
	for ctx.Err() == nil && !h.closed.Load() {
		s, err := h.start()
		if err != nil {
			h.healthy.Store(false)
			if started {
				h.status.Store("degraded: no se pudo recrear la sesión ETW: " + err.Error())
			} else {
				h.status.Store("failed: " + err.Error())
			}
			h.log.Error("no se pudo iniciar la sesión ETW", "err", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
			continue
		}
		started = true
		backoff = time.Second
		h.healthy.Store(true)
		h.status.Store("ok")
		reason := h.watch(ctx, s)
		h.healthy.Store(false)
		_ = s.Stop()
		if ctx.Err() != nil || h.closed.Load() {
			break
		}
		h.restarts.Add(1)
		h.log.Warn("sesión ETW caída: se recrea", "reason", reason)
		h.status.Store("degraded: sesión ETW recreada (" + reason + ")")
		if reason != "etw_provider_silent" {
			sig := shieldv1.Signal{
				TS:   time.Now(),
				Type: shieldv1.SigAgentTamper,
				Detail: map[string]string{
					"reason":  reason,
					"sensor":  "etw",
					"session": h.cfg.SessionName,
				},
			}
			select {
			case out <- sig:
			case <-ctx.Done():
			}
		}
	}
	h.status.Store("stopped")
	return nil
}

// watch bloquea hasta que ctx se cancela o la sesión deja de estar sana.
func (h *Hub) watch(ctx context.Context, s *Session) string {
	t := time.NewTicker(h.cfg.HealthEvery)
	defer t.Stop()
	okSince := time.Now()
	for {
		select {
		case <-ctx.Done():
			return "context_done"
		case <-s.Done():
			return "etw_session_stopped"
		case <-t.C:
			if h.closed.Load() {
				return "closed"
			}
			if _, err := QuerySession(h.cfg.SessionName); err != nil {
				return "etw_session_missing"
			}
			if time.Since(okSince) > time.Minute && h.Status() != "ok" {
				h.status.Store("ok")
			}
			h.mu.Lock()
			wantFiles := len(h.fileSubs) > 0
			h.mu.Unlock()
			if wantFiles && time.Since(time.Unix(0, h.lastFile.Load())) > h.cfg.SilenceRestart {
				return "etw_provider_silent"
			}
		}
	}
}

// Close para la sesión (idempotente). Lo usa el Close de Build.
func (h *Hub) Close() error {
	h.closed.Store(true)
	h.mu.Lock()
	s := h.sess
	h.mu.Unlock()
	if s == nil {
		return nil
	}
	err := s.Stop()
	if errors.Is(err, errSessionNotActive) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("etw: %w", err)
	}
	return nil
}
