package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/domain"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// ErrNotEnrolled indica que no hay identidad: hay que correr install/enroll.
var ErrNotEnrolled = errors.New("el agente no está enrolado: corré `shield-agent install` o `shield-agent enroll`")

// Config son los parámetros del runtime. Los intervalos se pueden achicar
// en los tests.
type Config struct {
	Version        string
	DataDir        string // donde se escribe status.json (vacío = no se escribe)
	TickInterval   time.Duration
	SendInterval   time.Duration
	TamperInterval time.Duration
	StatusInterval time.Duration
	RenewInterval  time.Duration
	RenewRetry     time.Duration
	EnrichTimeout  time.Duration
	EnrichWorkers  int
	BatchSize      int
	MaxBackoff     time.Duration
	PeerService    string        // servicio a vigilar (vacío = sin vigilancia cruzada)
	PeerGrace      time.Duration // gracia al arrancar el equipo
}

func (c *Config) defaults() {
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&c.TickInterval, time.Second)
	def(&c.SendInterval, 2*time.Second)
	def(&c.TamperInterval, WatchInterval)
	def(&c.StatusInterval, 5*time.Second)
	def(&c.RenewInterval, time.Hour)
	def(&c.RenewRetry, 10*time.Minute)
	def(&c.EnrichTimeout, 300*time.Millisecond)
	def(&c.MaxBackoff, 5*time.Minute)
	if c.EnrichWorkers <= 0 {
		c.EnrichWorkers = 4
	}
	if c.BatchSize <= 0 || c.BatchSize > 500 {
		c.BatchSize = 500
	}
}

// SensorSet es lo que arma la fábrica de sensores (refleja sensors.Result
// sin importar el adaptador Windows).
type SensorSet struct {
	Sources                []ports.SignalSource
	Enricher               ports.Enricher
	SkippedCanaryLocations func() []string
	Close                  func() error
}

// Deps son los adaptadores que usa el agente.
type Deps struct {
	Store           ports.Store
	Protector       ports.SecretProtector
	NewControlPlane func(id ports.Identity) (ports.ControlPlane, error)
	BuildSensors    func(view ports.PolicyView) (SensorSet, error)
	Host            ports.HostInfo
	Clock           ports.Clock
	Logger          *slog.Logger
	Services        ports.ServiceController // nil = sin vigilancia cruzada
	Uninstalling    func() bool
	TamperInbox     ports.TamperInbox // buzón del watchdog (nil = no hay)
}

// Agent es el runtime del agente: pipeline sensores -> enriquecedor ->
// motor (1 goroutine) -> decisor -> outbox, más heartbeat, envío del
// outbox, renovación de certificado y tamper. E1: solo sombra, sin ejecutor.
type Agent struct {
	cfg   Config
	d     Deps
	log   *slog.Logger
	audit *Auditor

	anchor  domain.TrustAnchor
	policy  *PolicyManager
	cp      ports.ControlPlane
	sensors SensorSet
	peer    *PeerWatcher

	signals chan shieldv1.Signal // enriquecidas -> motor
	wake    chan struct{}

	idMu    sync.Mutex
	id      ports.Identity
	leaf    *x509.Certificate
	lastCmd int64
	seenCmd map[string]bool

	stMu           sync.Mutex
	snap           StatusSnapshot
	sensorStatus   map[string]string
	failedReported map[string]bool
	runErr         map[string]string
}

// New arma el agente (no arranca nada).
func New(cfg Config, d Deps) *Agent {
	cfg.defaults()
	if d.Clock == nil {
		d.Clock = ports.SystemClock{}
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	a := &Agent{
		cfg: cfg, d: d, log: d.Logger,
		signals:        make(chan shieldv1.Signal, 4096),
		wake:           make(chan struct{}, 1),
		seenCmd:        map[string]bool{},
		sensorStatus:   map[string]string{},
		failedReported: map[string]bool{},
		runErr:         map[string]string{},
	}
	a.audit = NewAuditor(d.Store, d.Clock, d.Logger, a.wakeSender)
	return a
}

// Policy expone el gestor de política (tests y status).
func (a *Agent) Policy() *PolicyManager { return a.policy }

// Run corre el agente hasta que ctx se cancela.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.prepare(); err != nil {
		return err
	}
	a.audit.Record(shieldv1.AuditEntry{Kind: shieldv1.AuditAgentStarted,
		Message: "agente iniciado (E1: solo modo sombra)",
		Detail: map[string]string{"version": a.cfg.Version, "policy_version": fmt.Sprint(a.policy.Current().Version),
			"policy_default": fmt.Sprint(a.policy.UsingDefault())}})
	a.log.Info("agente iniciado", "agent_id", a.id.AgentID, "tenant_id", a.id.TenantID,
		"version", a.cfg.Version, "policy_version", a.policy.Current().Version, "mode", domain.E1Mode)

	var wg sync.WaitGroup
	run := func(f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	a.startPipeline(ctx, &wg)
	run(a.tamperLoop)
	run(a.statusLoop)
	if a.cp != nil {
		run(a.senderLoop)
		run(a.heartbeatLoop)
		run(a.renewLoop)
	}

	<-ctx.Done()
	wg.Wait()
	if a.sensors.Close != nil {
		if err := a.sensors.Close(); err != nil {
			a.log.Warn("error al cerrar los sensores", "err", err)
		}
	}
	a.audit.Record(shieldv1.AuditEntry{Kind: shieldv1.AuditAgentStopped, Message: "agente detenido"})
	a.writeStatus()
	return nil
}

// prepare carga identidad, ancla de confianza y política (re-verificando
// la caché), arma el canal con el servidor, los sensores y la vigilancia
// del otro servicio. No arranca goroutines.
func (a *Agent) prepare() error {
	id, ok, err := a.d.Store.LoadIdentity()
	if err != nil {
		return fmt.Errorf("leer la identidad: %w", err)
	}
	if !ok {
		return ErrNotEnrolled
	}
	keys, err := domain.ParseTenantKeys(id.TenantKeys)
	if err != nil {
		return fmt.Errorf("claves del tenant guardadas inválidas: %w", err)
	}
	a.anchor = domain.TrustAnchor{Keys: keys, TenantID: id.TenantID, AgentID: id.AgentID}
	a.id = id
	if ok, _ := a.d.Store.GetState(stateLastCmdSeq, &a.lastCmd); !ok {
		a.lastCmd = 0
	}

	a.policy = NewPolicyManager(a.anchor, a.d.Store, a.audit, a.d.Clock, a.log)
	a.policy.LoadCached()

	// Canal con el servidor. Si la clave no se puede descifrar (por
	// ejemplo, la base se copió a otro equipo) el agente sigue detectando
	// y encolando sin red.
	if cert, leaf, err := a.loadClientCert(id); err != nil {
		a.emitTamper("client_cert_unavailable", map[string]string{"error": err.Error()})
		a.log.Error("sin certificado de cliente: se detecta y encola sin canal", "err", err)
	} else if cp, err := a.d.NewControlPlane(id); err != nil {
		a.log.Error("no se pudo armar el canal con el servidor", "err", err)
	} else {
		cp.SetClientCertificate(cert)
		a.cp = cp
		a.leaf = leaf
	}

	if a.d.BuildSensors != nil {
		set, err := a.d.BuildSensors(a.policy)
		if err != nil {
			a.emitTamper("sensors_build_failed", map[string]string{"error": err.Error()})
			a.log.Error("no se pudieron armar los sensores", "err", err)
		} else {
			a.sensors = set
		}
	}
	if a.d.Services != nil && a.cfg.PeerService != "" {
		a.peer = &PeerWatcher{
			Peer: a.cfg.PeerService, Source: "agent", Services: a.d.Services,
			Uninstalling: a.d.Uninstalling, Clock: a.d.Clock, Logger: a.log, Grace: a.cfg.PeerGrace,
			OnTamper: func(ev ports.TamperEvent) {
				a.emitTamper(ev.What, map[string]string{"peer": ev.Peer, "detail": ev.Detail, "source": ev.Source})
			},
		}
	}
	return nil
}

// ------------------------------------------------------------- pipeline

func (a *Agent) startPipeline(ctx context.Context, wg *sync.WaitGroup) {
	raw := make(chan shieldv1.Signal, 4096)
	for _, src := range a.sensors.Sources {
		a.setSensorStatus(src.Name(), "starting")
		wg.Add(1)
		go func(src ports.SignalSource) {
			defer wg.Done()
			a.superviseSource(ctx, src, raw)
		}(src)
	}
	for i := 0; i < a.cfg.EnrichWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.enrichLoop(ctx, raw)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		a.engineLoop(ctx)
	}()
}

// superviseSource corre un sensor y lo reinicia con backoff si termina con
// error (emite agent_tamper: un sensor caído es posible sabotaje).
func (a *Agent) superviseSource(ctx context.Context, src ports.SignalSource, out chan<- shieldv1.Signal) {
	backoff := time.Second
	name := src.Name()
	for {
		a.stMu.Lock()
		delete(a.runErr, name)
		a.stMu.Unlock()
		err := src.Run(ctx, out)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			a.log.Info("el sensor terminó sin error", "sensor", name)
			return
		}
		a.stMu.Lock()
		a.runErr[name] = err.Error()
		a.sensorStatus[name] = "failed: " + err.Error()
		a.stMu.Unlock()
		a.log.Error("el sensor terminó con error: se reinicia", "sensor", name, "err", err, "en", backoff)
		a.emitTamper("sensor_stopped", map[string]string{"sensor": name, "error": err.Error()})
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > time.Minute {
			backoff = time.Minute
		}
	}
}

func (a *Agent) enrichLoop(ctx context.Context, raw <-chan shieldv1.Signal) {
	for {
		select {
		case <-ctx.Done():
			return
		case s := <-raw:
			if s.ID == "" {
				s.ID = NewUUID()
			}
			if a.sensors.Enricher != nil && s.PID != 0 {
				ectx, cancel := context.WithTimeout(ctx, a.cfg.EnrichTimeout)
				a.sensors.Enricher.Enrich(ectx, &s)
				cancel()
			}
			select {
			case a.signals <- s:
			case <-ctx.Done():
				return
			}
		}
	}
}

// engineLoop es la ÚNICA goroutine que toca el motor de score.
func (a *Agent) engineLoop(ctx context.Context) {
	engine := domain.NewEngine(a.policy.Current(), a.anchor.AgentID)
	var pts []domain.ScorePoint
	if ok, err := a.d.Store.GetState(stateMaxScore, &pts); ok && err == nil {
		engine.RestoreMax(pts)
	}
	policyCh := a.policy.Subscribe()
	tick := time.NewTicker(a.cfg.TickInterval)
	defer tick.Stop()
	lastMax, lastPersist := -1, time.Time{}
	persist := func(now time.Time, force bool) {
		m, _ := engine.Max24h(now)
		if force || m != lastMax || now.Sub(lastPersist) >= time.Minute {
			if err := a.d.Store.PutState(stateMaxScore, engine.MaxPoints()); err != nil {
				a.log.Warn("no se pudo guardar el máximo de score", "err", err)
			}
			lastMax, lastPersist = m, now
		}
	}
	for {
		select {
		case <-ctx.Done():
			persist(a.d.Clock.Now(), true)
			return
		case p := <-policyCh:
			engine.SetPolicy(p)
		case s := <-a.signals:
			now := a.d.Clock.Now()
			as := engine.Observe(s, now)
			a.publishSignal(*as.Signal)
			if as.Changed {
				a.publishDecision(engine.Policy(), as)
			}
			a.updateScore(engine, as, now)
			persist(now, false)
		case <-tick.C:
			now := a.d.Clock.Now()
			as := engine.Tick(now)
			if as.Changed {
				a.publishDecision(engine.Policy(), as)
			}
			a.updateScore(engine, as, now)
			persist(now, false)
		}
	}
}

func (a *Agent) publishSignal(s shieldv1.Signal) {
	if s.Allowed {
		a.log.Info("señal de proceso permitido (p=0)", "type", s.Type, "pid", s.PID, "image", s.Image,
			"allowlist_id", s.Detail["allowlist_id"])
	}
	a.publish(shieldv1.AgentEvent{ID: NewUUID(), Kind: shieldv1.EventSignal, TS: s.TS, Signal: &s})
}

func (a *Agent) publishDecision(p shieldv1.Policy, as domain.Assessment) {
	d := domain.BuildDecision(NewUUID(), as, p, domain.ProfileFor(p, a.anchor.AgentID), domain.KillSwitch{})
	a.publish(shieldv1.AgentEvent{ID: NewUUID(), Kind: shieldv1.EventDecision, TS: as.TS, Decision: &d})
	attrs := []any{"from", d.PrevLevel, "to", d.Level, "score", d.Score, "mode", d.Mode,
		"protected", d.Protected, "pid", d.AttributedPID, "image", d.AttributedImage}
	for _, act := range d.Actions {
		attrs = append(attrs, "accion", act.Reason)
	}
	a.log.Warn("cambio de nivel de riesgo", attrs...)
}

func (a *Agent) publish(e shieldv1.AgentEvent) {
	if err := a.d.Store.Enqueue(e); err != nil {
		a.log.Error("no se pudo encolar el evento", "kind", e.Kind, "err", err)
		return
	}
	a.wakeSender()
}

func (a *Agent) wakeSender() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// emitTamper inyecta una señal agent_tamper en el motor (sin enriquecer) y
// la deja en la auditoría local.
func (a *Agent) emitTamper(what string, detail map[string]string) {
	d := map[string]string{"what": what}
	for k, v := range detail {
		if v != "" {
			d[k] = v
		}
	}
	s := shieldv1.Signal{ID: NewUUID(), TS: a.d.Clock.Now(), Type: shieldv1.SigAgentTamper, Detail: d}
	select {
	case a.signals <- s:
	default:
		a.log.Error("cola de señales llena: se pierde una señal de tamper", "what", what)
	}
	a.audit.Record(shieldv1.AuditEntry{Kind: shieldv1.AuditTamper,
		Message: "posible manipulación del agente: " + what, Detail: d})
}

// --------------------------------------------------------------- tamper

func (a *Agent) tamperLoop(ctx context.Context) {
	t := time.NewTicker(a.cfg.TamperInterval)
	defer t.Stop()
	for {
		a.tamperRound()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *Agent) tamperRound() {
	for _, src := range a.sensors.Sources {
		name := src.Name()
		own := src.Status()
		selfFailed := strings.HasPrefix(own, "failed")
		a.stMu.Lock()
		prev := a.failedReported[name]
		a.failedReported[name] = selfFailed
		reported := own
		if re := a.runErr[name]; re != "" {
			// Run terminó con error y el supervisor lo está reiniciando.
			reported = "failed: " + re
		}
		a.sensorStatus[name] = reported
		a.stMu.Unlock()
		if selfFailed && !prev {
			a.emitTamper("sensor_failed", map[string]string{"sensor": name, "status": own})
		}
	}
	if a.peer != nil {
		a.peer.Check()
		a.setSensorStatus("watchdog", a.peer.Status())
	}
	if a.d.TamperInbox != nil {
		evs, err := a.d.TamperInbox.Drain()
		if err != nil {
			a.log.Warn("no se pudo leer el buzón del watchdog", "err", err)
		}
		for _, ev := range evs {
			d := map[string]string{"source": ev.Source, "peer": ev.Peer, "detail": ev.Detail}
			if !ev.TS.IsZero() {
				d["seen_at"] = ev.TS.UTC().Format(time.RFC3339)
			}
			a.emitTamper(ev.What, d)
		}
	}
}

func (a *Agent) setSensorStatus(name, st string) {
	a.stMu.Lock()
	a.sensorStatus[name] = st
	a.stMu.Unlock()
}

// --------------------------------------------------------------- estado

func (a *Agent) updateScore(e *domain.Engine, as domain.Assessment, now time.Time) {
	m, at := e.Max24h(now)
	a.stMu.Lock()
	a.snap.Score, a.snap.Level, a.snap.MaxScore24h, a.snap.MaxScoreAt = as.Score, as.Level, m, at
	a.snap.Contributors = as.Contributors
	a.stMu.Unlock()
}

// Snapshot arma el estado actual (heartbeat, status.json).
func (a *Agent) Snapshot() StatusSnapshot {
	a.stMu.Lock()
	s := a.snap
	s.Sensors = make(map[string]string, len(a.sensorStatus))
	for k, v := range a.sensorStatus {
		s.Sensors[k] = v
	}
	a.stMu.Unlock()
	if s.Level == "" {
		s.Level = shieldv1.LevelNone
	}
	a.idMu.Lock()
	id, leaf := a.id, a.leaf
	a.idMu.Unlock()
	s.UpdatedAt = a.d.Clock.Now()
	s.AgentVersion = a.cfg.Version
	s.AgentID, s.TenantID, s.Hostname, s.AgentsURL = id.AgentID, id.TenantID, a.d.Host.Hostname, id.AgentsURL
	if a.policy != nil {
		p := a.policy.Current()
		s.ModeEffective = domain.EffectiveMode(p, domain.KillSwitch{})
		s.PolicyVersion, s.PolicySeq, s.PolicyDefault = p.Version, a.policy.AppliedSeq(), a.policy.UsingDefault()
		s.ClockOffset = a.policy.ClockOffset().String()
	}
	if n, err := a.d.Store.OutboxLen(); err == nil {
		s.OutboxPending = n
	}
	if a.sensors.SkippedCanaryLocations != nil {
		s.SkippedCanaries = a.sensors.SkippedCanaryLocations()
	}
	if leaf != nil {
		s.CertNotAfter, s.CertRenewAt = leaf.NotAfter, RenewDue(leaf)
	}
	return s
}

func (a *Agent) statusLoop(ctx context.Context) {
	t := time.NewTicker(a.cfg.StatusInterval)
	defer t.Stop()
	for {
		a.writeStatus()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *Agent) writeStatus() {
	if a.cfg.DataDir == "" {
		return
	}
	if err := WriteStatusFile(a.cfg.DataDir, a.Snapshot()); err != nil {
		a.log.Debug("no se pudo escribir status.json", "err", err)
	}
}

// ---------------------------------------------------------- certificados

func (a *Agent) loadClientCert(id ports.Identity) (tls.Certificate, *x509.Certificate, error) {
	der, err := a.d.Protector.Unprotect(id.KeyBlob)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("descifrar la clave del agente: %w", err)
	}
	defer zero(der)
	key, err := loadKey(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return BuildClientCert(id.CertPEM, id.CAChainPEM, key)
}

func (a *Agent) identity() ports.Identity {
	a.idMu.Lock()
	defer a.idMu.Unlock()
	return a.id
}
