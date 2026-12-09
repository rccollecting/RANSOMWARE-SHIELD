package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/fake"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/store"
	"github.com/rccollecting/ransomware-shield/agent/internal/domain"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

func fastConfig(dataDir string) Config {
	return Config{DataDir: dataDir, TickInterval: 20 * time.Millisecond, SendInterval: 20 * time.Millisecond,
		TamperInterval: 30 * time.Millisecond, StatusInterval: 30 * time.Millisecond}
}

func runAgent(t *testing.T, a *Agent) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	return func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("el agente no terminó")
		}
	}
}

func findDecision(evs []shieldv1.AgentEvent, level shieldv1.Level) *shieldv1.Decision {
	for _, e := range evs {
		if e.Kind == shieldv1.EventDecision && e.Decision != nil && e.Decision.Level == level {
			return e.Decision
		}
	}
	return nil
}

// Pipeline completo con fakes: canario tocado por un proceso no permitido
// -> score 100 -> decisión Critical en sombra con would_have=true, enviada
// al servidor; el heartbeat informa modo sombra (tasks 1.4.8, 1.5.1).
func TestPipelineCanaryShadowDecision(t *testing.T) {
	h := newHarness(t)
	src := fake.NewSource("canary")
	enr := &fake.Enricher{ByPID: map[uint32]shieldv1.Signal{4321: {
		Image: `C:\Users\u\AppData\Local\Temp\ransim.exe`, ImageSHA256: "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0"}}}
	a := h.agent(fastConfig(h.dir), func(d *Deps) {
		d.BuildSensors = func(ports.PolicyView) (SensorSet, error) {
			return SensorSet{Sources: []ports.SignalSource{src}, Enricher: enr,
				SkippedCanaryLocations: func() []string { return []string{"onedrive"} }}, nil
		}
	})
	stop := runAgent(t, a)
	src.Emit(shieldv1.Signal{TS: h.clock.Now(), Type: shieldv1.SigCanaryModified, PID: 4321, Path: `C:\Users\u\Documents\~$00_shield.docx`})

	var d *shieldv1.Decision
	waitFor(t, 5*time.Second, "decisión Critical en el servidor", func() bool {
		evs, _ := h.cp.Snapshot()
		d = findDecision(evs, shieldv1.LevelCritical)
		return d != nil
	})
	if d.Mode != shieldv1.ModeShadow || d.Score != 100 || d.AttributedPID != 4321 ||
		d.AttributedImage != `C:\Users\u\AppData\Local\Temp\ransim.exe` {
		t.Fatalf("decisión: %+v", d)
	}
	if len(d.Actions) == 0 {
		t.Fatal("Critical debe registrar lo que habría hecho")
	}
	for _, act := range d.Actions {
		if !act.WouldHave {
			t.Fatalf("E1 no ejecuta: %+v", act)
		}
	}
	waitFor(t, 5*time.Second, "heartbeat", func() bool { _, hbs := h.cp.Snapshot(); return len(hbs) > 0 })
	_, hbs := h.cp.Snapshot()
	hb := hbs[0]
	if hb.ModeEffective != shieldv1.ModeShadow || hb.IsolationState != shieldv1.IsolationNone || hb.PolicySeqApplied != 1 ||
		len(hb.SkippedCanaryLocations) != 1 {
		t.Fatalf("heartbeat: %+v", hb)
	}
	stop()

	st, err := ReadStatusFile(h.dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.MaxScore24h != 100 || st.ModeEffective != shieldv1.ModeShadow || st.AgentID != "a1" {
		t.Fatalf("status.json: %+v", st)
	}
	// El máximo de 24 h sobrevive al reinicio.
	var pts []domain.ScorePoint
	if ok, _ := h.db.GetState(StateMaxScore, &pts); !ok || len(pts) == 0 {
		t.Fatal("el máximo de score no se persistió")
	}
	ks := h.auditKinds()
	if countKind(ks, shieldv1.AuditAgentStarted) != 1 || countKind(ks, shieldv1.AuditAgentStopped) != 1 {
		t.Fatalf("auditoría de arranque/parada: %v", ks)
	}
}

// Un sensor que se declara caído, uno que termina con error, el watchdog
// parado y un aviso del watchdog: todo termina en agent_tamper (tasks 1.4.7).
func TestTamperSignals(t *testing.T) {
	h := newHarness(t)
	etw := fake.NewSource("etw_file")
	vss := fake.NewSource("vss")
	inbox := &fake.TamperLog{}
	_ = inbox.Record(ports.TamperEvent{TS: t0, Source: "watchdog", What: "peer_stopped", Peer: AgentServiceName, Detail: "parado"})
	svcs := fake.NewServices(map[string]string{WatchdogServiceName: "stopped"})
	cfg := fastConfig("")
	cfg.PeerService = WatchdogServiceName
	a := h.agent(cfg, func(d *Deps) {
		d.BuildSensors = func(ports.PolicyView) (SensorSet, error) {
			return SensorSet{Sources: []ports.SignalSource{etw, vss}}, nil
		}
		d.Services, d.TamperInbox = svcs, inbox
	})
	stop := runAgent(t, a)
	etw.SetStatus("failed: la sesión ETW se cerró")
	vss.FailWith(errors.New("WMI no responde"))

	want := map[string]bool{"sensor_failed": false, "sensor_stopped": false, "peer_stopped": false}
	waitFor(t, 5*time.Second, "señales agent_tamper", func() bool {
		evs, _ := h.cp.Snapshot()
		for _, e := range evs {
			if e.Kind == shieldv1.EventSignal && e.Signal.Type == shieldv1.SigAgentTamper {
				want[e.Signal.Detail["what"]] = true
			}
		}
		return want["sensor_failed"] && want["sensor_stopped"] && want["peer_stopped"]
	})
	if svcs.StartCount(WatchdogServiceName) == 0 {
		t.Fatal("el agente debía arrancar al watchdog parado")
	}
	snap := a.Snapshot()
	if snap.Sensors["etw_file"] != "failed: la sesión ETW se cerró" || snap.Sensors["watchdog"] == "" {
		t.Fatalf("estado de sensores: %+v", snap.Sensors)
	}
	stop()
	if n := countKind(h.auditKinds(), shieldv1.AuditTamper); n < 3 {
		t.Fatalf("esperaba al menos 3 auditorías de tamper, hubo %d", n)
	}
	// sensor_failed se informa una vez por transición, no en cada ronda.
	evs, _ := h.cp.Snapshot()
	n := 0
	for _, e := range evs {
		if e.Kind == shieldv1.EventSignal && e.Signal.Type == shieldv1.SigAgentTamper && e.Signal.Detail["what"] == "sensor_failed" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("sensor_failed se emitió %d veces", n)
	}
}

func TestNotEnrolled(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "a.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h := &harness{t: t, db: db, clock: fake.NewClock(t0), cp: fake.NewControlPlane()}
	if err := h.agent(Config{}, nil).Run(context.Background()); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("esperaba ErrNotEnrolled: %v", err)
	}
}

// Sin poder descifrar la clave (base copiada a otro equipo) el agente sigue
// detectando y encolando sin canal, y lo reporta como tamper.
func TestUndecryptableKeyKeepsDetecting(t *testing.T) {
	h := newHarness(t)
	a := h.prepared(Config{}, func(d *Deps) { d.Protector = brokenProtector{} })
	if a.cp != nil {
		t.Fatal("sin clave no hay canal")
	}
	if countKind(h.auditKinds(), shieldv1.AuditTamper) != 1 {
		t.Fatal("debía auditar el problema")
	}
	if err := a.FlushOutbox(context.Background()); err == nil {
		t.Fatal("sin canal FlushOutbox falla y conserva la cola")
	}
}

type brokenProtector struct{}

func (brokenProtector) Protect(b []byte) ([]byte, error) { return nil, errors.New("sin DPAPI") }
func (brokenProtector) Unprotect([]byte) ([]byte, error) {
	return nil, errors.New("la clave fue protegida en otra máquina")
}

func TestStatusFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	in := StatusSnapshot{AgentID: "a1", Score: 42, Level: shieldv1.LevelMedium, ModeEffective: shieldv1.ModeShadow,
		UpdatedAt: t0, Sensors: map[string]string{"etw_file": "ok"}}
	if err := WriteStatusFile(dir, in); err != nil {
		t.Fatal(err)
	}
	out, err := ReadStatusFile(dir)
	if err != nil || out.AgentID != "a1" || out.Score != 42 || !out.UpdatedAt.Equal(t0) || out.Sensors["etw_file"] != "ok" {
		t.Fatalf("%+v %v", out, err)
	}
}
