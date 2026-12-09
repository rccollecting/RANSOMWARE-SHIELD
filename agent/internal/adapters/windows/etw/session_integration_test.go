//go:build windows && integration

package etw

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

const testSession = "RansomwareShield-RT-Test"

func integrationConfig() Config {
	return Config{
		Name: testSession,
		Providers: []Provider{
			{GUID: KernelFileGUID, MatchAny: FileKeywords},
			{GUID: KernelProcessGUID, MatchAny: ProcessKeyword},
		},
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

func TestRealEventsParseIntoTypedFileAndProcessEvents(t *testing.T) {
	fp := NewFileParser()
	files := make(chan FileEvent, 4096)
	procs := make(chan ProcessEvent, 4096)
	s, err := Start(integrationConfig(), func(r Record) {
		if ev, ok := fp.Parse(r); ok {
			select {
			case files <- ev:
			default:
			}
		}
		if ev, ok := ParseProcess(r); ok {
			select {
			case procs <- ev:
			default:
			}
		}
	})
	if err != nil {
		skipIfDenied(t, err)
		t.Fatal(err)
	}
	defer s.Stop()

	dir := t.TempDir()
	name := filepath.Join(dir, "canary-probe.txt")
	renamed := name + ".locked"
	if err := os.WriteFile(name, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name, renamed); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(renamed); err != nil {
		t.Fatal(err)
	}
	child := exec.Command("cmd.exe", "/c", "exit", "0")
	if err := child.Run(); err != nil {
		t.Fatal(err)
	}

	vols := LoadVolumeMap()
	want := map[FileOp]bool{FileCreate: false, FileWrite: false, FileRename: false, FileDelete: false}
	sawChild := false
	deadline := time.After(10 * time.Second)
	for !(want[FileCreate] && want[FileWrite] && want[FileRename] && want[FileDelete] && sawChild) {
		select {
		case ev := <-files:
			p := vols.ToDOS(ev.Path)
			if strings.EqualFold(filepath.Base(p), "canary-probe.txt") || strings.EqualFold(filepath.Base(p), "canary-probe.txt.locked") {
				if ev.PID != uint32(os.Getpid()) {
					t.Errorf("%v attributed to pid %d, want %d", ev.Op, ev.PID, os.Getpid())
				}
				want[ev.Op] = true
			}
		case ev := <-procs:
			if ev.Kind == ProcessStarted && strings.EqualFold(ev.Image, "cmd.exe") && ev.ParentPID == uint32(os.Getpid()) {
				sawChild = true
			}
		case <-deadline:
			t.Fatalf("timeout; file ops seen=%v child process=%v", want, sawChild)
		}
	}
}
