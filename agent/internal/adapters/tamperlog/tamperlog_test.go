package tamperlog

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

func TestRecordDrain(t *testing.T) {
	dir := t.TempDir()
	watchdog, agent := New(dir), New(dir) // dos procesos, mismo archivo
	ts := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	for _, what := range []string{"peer_stopped", "peer_missing"} {
		if err := watchdog.Record(ports.TamperEvent{TS: ts, Source: "watchdog", What: what, Peer: "ShieldAgent"}); err != nil {
			t.Fatal(err)
		}
	}
	evs, err := agent.Drain()
	if err != nil || len(evs) != 2 || evs[0].What != "peer_stopped" || !evs[1].TS.Equal(ts) {
		t.Fatalf("%+v %v", evs, err)
	}
	if evs, err := agent.Drain(); err != nil || len(evs) != 0 {
		t.Fatalf("el buzón debía quedar vacío: %+v %v", evs, err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); !os.IsNotExist(err) {
		t.Fatal("el archivo debía consumirse")
	}
}

// Si el agente murió a mitad de un Drain, el ".processing" se procesa
// primero; una línea ilegible se reporta como manipulación.
func TestDrainLeftoverAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	l := New(dir)
	proc := filepath.Join(dir, FileName+".processing")
	if err := os.WriteFile(proc, []byte("{\"what\":\"peer_stopped\",\"source\":\"watchdog\"}\nbasura\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = l.Record(ports.TamperEvent{Source: "watchdog", What: "peer_missing"})
	evs, err := l.Drain()
	if err != nil || len(evs) != 3 {
		t.Fatalf("%+v %v", evs, err)
	}
	if evs[0].What != "peer_stopped" || evs[1].What != "tamper_log_corrupt" || evs[2].What != "peer_missing" {
		t.Fatalf("orden/contenido: %+v", evs)
	}
}
