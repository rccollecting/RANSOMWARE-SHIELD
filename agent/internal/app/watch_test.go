package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/fake"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

func TestPeerWatcher(t *testing.T) {
	clock := fake.NewClock(t0)
	svcs := fake.NewServices(map[string]string{AgentServiceName: "stopped"})
	var evs []ports.TamperEvent
	var uninstalling atomic.Bool
	w := &PeerWatcher{Peer: AgentServiceName, Source: "watchdog", Services: svcs, Clock: clock, Logger: quietLog(),
		Grace: 90 * time.Second, Uninstalling: uninstalling.Load, OnTamper: func(ev ports.TamperEvent) { evs = append(evs, ev) }}

	// Arranque del equipo: dentro de la gracia se arranca sin reportar.
	w.Check()
	if svcs.StartCount(AgentServiceName) != 1 || len(evs) != 0 {
		t.Fatalf("en gracia: starts %d, tamper %d", svcs.StartCount(AgentServiceName), len(evs))
	}
	// Después de la gracia, alguien lo para: se reinicia y se reporta.
	clock.Advance(2 * time.Minute)
	svcs.SetState(AgentServiceName, "stopped")
	w.Check()
	if svcs.StartCount(AgentServiceName) != 2 || len(evs) != 1 || evs[0].What != "peer_stopped" || evs[0].Peer != AgentServiceName {
		t.Fatalf("tras la gracia: %+v", evs)
	}
	// Desinstalación en curso: no se toca nada.
	uninstalling.Store(true)
	svcs.SetState(AgentServiceName, "stopped")
	w.Check()
	if svcs.StartCount(AgentServiceName) != 2 || len(evs) != 1 {
		t.Fatal("con la marca de desinstalación no se reinicia ni se reporta")
	}
	uninstalling.Store(false)
	// Servicio borrado: se reporta una sola vez.
	delete(svcs.States, AgentServiceName)
	w.Check()
	w.Check()
	w.Check()
	if len(evs) != 2 || evs[1].What != "peer_missing" {
		t.Fatalf("missing: %+v", evs)
	}
	if w.Status() == "ok" {
		t.Fatal("el estado debe reflejar la falla")
	}
}

func TestRunWatchdogRecordsForAgent(t *testing.T) {
	svcs := fake.NewServices(map[string]string{AgentServiceName: "stopped"})
	inbox := &fake.TamperLog{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunWatchdog(ctx, WatchdogConfig{Services: svcs, Recorder: inbox, Logger: quietLog(), Interval: 10 * time.Millisecond})
		close(done)
	}()
	waitFor(t, 5*time.Second, "reinicio del agente", func() bool { return svcs.StartCount(AgentServiceName) > 0 })
	cancel()
	<-done
	evs, _ := inbox.Drain()
	if len(evs) != 1 || evs[0].Source != "watchdog" || evs[0].What != "peer_stopped" {
		t.Fatalf("buzón: %+v", evs)
	}
}
