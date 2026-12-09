//go:build windows && integration

package etw

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"ransomware-shield/agent/internal/domain"
)

const testSession = "RansomwareShield-RT-Test"

var kernelFileGUID = windows.GUID{Data1: 0xEDD08927, Data2: 0x9CC4, Data3: 0x4E65, Data4: [8]byte{0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}}

func integrationConfig() Config {
	return Config{
		Name:      testSession,
		Providers: []Provider{{GUID: kernelFileGUID, MatchAny: 0x10 | 0x20 | 0x80 | 0x200 | 0x400 | 0x800}},
	}
}

func skipIfDenied(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, syscall.Errno(5)) { // ERROR_ACCESS_DENIED
		t.Skipf("ETW sessions need an elevated shell: %v", err)
	}
}

func TestSessionReceivesRealEventsAndStopsCleanly(t *testing.T) {
	var got atomic.Int64
	s, err := Start(integrationConfig(), func(Record) { got.Add(1) })
	if err != nil {
		skipIfDenied(t, err)
		t.Fatal(err)
	}
	defer s.Stop()

	f := filepath.Join(t.TempDir(), "probe.txt")
	deadline := time.Now().Add(5 * time.Second)
	for got.Load() == 0 && time.Now().Before(deadline) {
		_ = os.WriteFile(f, []byte("x"), 0o600)
		time.Sleep(200 * time.Millisecond)
	}
	if got.Load() == 0 {
		t.Fatal("no Kernel-File event within 5s")
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("Done not closed after Stop")
	}
}

func TestStartCleansOrphanSessionWithSameName(t *testing.T) {
	first, err := Start(integrationConfig(), func(Record) {})
	if err != nil {
		skipIfDenied(t, err)
		t.Fatal(err)
	}
	defer first.Stop()
	// Second Start with the same name simulates the agent restarting after a
	// crash that left the session behind.
	second, err := Start(integrationConfig(), func(Record) {})
	if err != nil {
		t.Fatalf("orphan was not cleaned: %v", err)
	}
	defer second.Stop()
}

func TestSuperviseRecreatesKilledSession(t *testing.T) {
	signals := make(chan domain.Signal, 4)
	var events atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		errc <- Supervise(ctx, integrationConfig(), func(Record) { events.Add(1) },
			func(s domain.Signal) { signals <- s }, time.Now)
	}()
	defer func() { cancel(); <-errc }()

	time.Sleep(time.Second)
	select {
	case s := <-signals:
		// Start failed outright (not elevated).
		t.Skipf("session could not start, signal %s (shell not elevated?)", s.Type)
	default:
	}

	if err := StopByName(testSession); err != nil { // the attacker kills the session
		t.Fatal(err)
	}
	select {
	case s := <-signals:
		if s.Type != domain.AgentTamper {
			t.Fatalf("signal = %s", s.Type)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no agent_tamper after killing the session")
	}

	f := filepath.Join(t.TempDir(), "again.txt")
	before := events.Load()
	deadline := time.Now().Add(10 * time.Second)
	for events.Load() == before && time.Now().Before(deadline) {
		_ = os.WriteFile(f, []byte("y"), 0o600)
		time.Sleep(200 * time.Millisecond)
	}
	if events.Load() == before {
		t.Fatal("session was not recreated or delivers no events")
	}
}
