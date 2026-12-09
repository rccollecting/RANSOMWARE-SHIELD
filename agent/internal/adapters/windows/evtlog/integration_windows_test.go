//go:build windows && integration

package evtlog

import (
	"context"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Usa el canal operativo de PowerShell (cada consola nueva escribe 40961
// y 40962): no hace falta tocar servicios ni registrar orígenes.
func TestSubscriptionReceivesEvents(t *testing.T) {
	const ch = "Microsoft-Windows-PowerShell/Operational"
	s := newSource("pwsh", ch, "*[System[(EventID=40961 or EventID=40962)]]", "degraded: canal no disponible", nil, func(e Event) (shieldv1.Signal, bool) {
		return shieldv1.Signal{TS: e.Time, Type: shieldv1.SigAgentTamper, PID: e.ExecPID, Detail: map[string]string{"event_id": strconv.Itoa(int(e.EventID))}}, true
	})
	out := make(chan shieldv1.Signal, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, out); close(done) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(5 * time.Second); s.Status() != "ok"; {
		if time.Now().After(deadline) {
			t.Fatalf("status = %s", s.Status())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Unos segundos sin eventos: la suscripción no se tiene que cortar.
	time.Sleep(3 * time.Second)
	if s.Status() != "ok" {
		t.Fatalf("status tras esperar = %s", s.Status())
	}
	c := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "exit 0")
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	// Otros tests en paralelo también lanzan PowerShell: se busca el nuestro.
	timeout := time.After(10 * time.Second)
wait:
	for {
		select {
		case sig := <-out:
			t.Logf("evento %s pid=%d (nuestro powershell pid=%d)", sig.Detail["event_id"], sig.PID, c.Process.Pid)
			if sig.PID == uint32(c.Process.Pid) {
				break wait
			}
		case <-timeout:
			t.Fatalf("no llegó el evento con ExecPID=%d; status=%s recibidos=%d", c.Process.Pid, s.Status(), s.Received())
		}
	}
	if s.Status() != "ok" {
		t.Fatalf("status = %s", s.Status())
	}
}

func TestDefenderMissingChannelDegrades(t *testing.T) {
	s := NewDefender(DefenderConfig{Channel: "Microsoft-Windows-NoExiste/Operational"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, make(chan shieldv1.Signal, 1)); close(done) }()
	for deadline := time.Now().Add(5 * time.Second); s.Status() == "starting"; {
		if time.Now().After(deadline) {
			t.Fatal("sigue en starting")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if s.Status() != "degraded: Defender no disponible" {
		t.Fatalf("status = %q", s.Status())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run no terminó al cancelar")
	}
}

func TestRealDefenderAndSystemChannels(t *testing.T) {
	for _, s := range []*Source{NewDefender(DefenderConfig{}), NewSCM(SCMConfig{})} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { s.Run(ctx, make(chan shieldv1.Signal, 16)); close(done) }()
		time.Sleep(3 * time.Second)
		t.Logf("%s: %s (recibidos %d)", s.Name(), s.Status(), s.Received())
		if s.Status() != "ok" {
			t.Errorf("%s: status = %s", s.Name(), s.Status())
		}
		cancel()
		<-done
	}
}
