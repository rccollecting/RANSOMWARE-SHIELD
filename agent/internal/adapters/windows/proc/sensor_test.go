//go:build windows

package proc

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/etw"
	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

var t0 = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func rules(t *testing.T) *app.CmdRuleSet {
	t.Helper()
	data, err := os.ReadFile("testdata/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := app.ParseCmdRules(data)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

type rig struct {
	got   []domain.Signal
	lines map[uint32]string
	s     *Sensor
}

func newRig(t *testing.T) *rig {
	r := &rig{lines: map[uint32]string{}}
	read := func(pid uint32) (string, error) {
		l, ok := r.lines[pid]
		if !ok {
			return "", errors.New("process gone")
		}
		return l, nil
	}
	r.s = New(rules(t), read, func(s domain.Signal) { r.got = append(r.got, s) })
	return r
}

func start(pid, parent uint32, image string) etw.ProcessEvent {
	return etw.ProcessEvent{Kind: etw.ProcessStarted, PID: pid, ParentPID: parent, Image: image, At: t0}
}

func TestToolRuleIsAttributedToTheParentProcess(t *testing.T) {
	r := newRig(t)
	r.lines[50] = `toolx frob widgets /all`
	r.s.HandleProcess(start(50, 10, "toolx.exe"))
	if len(r.got) != 1 {
		t.Fatalf("signals = %+v", r.got)
	}
	g := r.got[0]
	if g.Type != domain.ShadowCopyDeleteCmd || g.PID != 10 || g.Image != "" || !g.At.Equal(t0) {
		t.Fatalf("signal = %+v", g)
	}
	if g.Evidence["rule"] != "tool_rule" || g.Evidence["child_pid"] != "50" {
		t.Fatalf("evidence = %v", g.Evidence)
	}
}

func TestShellRuleIsAttributedToTheProcessItself(t *testing.T) {
	r := newRig(t)
	r.lines[60] = `C:\x\cmdlet-q.exe -wipe now`
	r.s.HandleProcess(start(60, 10, "cmdlet-q.exe"))
	if len(r.got) != 1 || r.got[0].PID != 60 || r.got[0].Image != "cmdlet-q.exe" || r.got[0].Type != domain.DefenseEvasion {
		t.Fatalf("signals = %+v", r.got)
	}
}

func TestBenignAndUnreadableCommandLinesEmitNothing(t *testing.T) {
	r := newRig(t)
	r.lines[70] = `toolx list`
	r.s.HandleProcess(start(70, 10, "toolx.exe"))
	r.s.HandleProcess(start(71, 10, "toolx.exe")) // exited before it could be read
	if len(r.got) != 0 {
		t.Fatalf("signals = %+v", r.got)
	}
	if r.s.Unreadable() != 1 {
		t.Fatalf("unreadable = %d, want 1", r.s.Unreadable())
	}
}

func TestStoppedProcessesAreIgnoredAndRulesCanBeSwapped(t *testing.T) {
	r := newRig(t)
	r.lines[80] = `toolx frob widgets`
	r.s.HandleProcess(etw.ProcessEvent{Kind: etw.ProcessStopped, PID: 80, At: t0})
	if len(r.got) != 0 {
		t.Fatalf("signals = %+v", r.got)
	}
	empty, err := app.ParseCmdRules([]byte(`{"version":1,"rules":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	r.s.SetRules(empty)
	r.s.HandleProcess(start(80, 10, "toolx.exe"))
	if len(r.got) != 0 {
		t.Fatalf("hot-swapped empty rules still matched: %+v", r.got)
	}
}

func TestReadCommandLineOfAChildProcess(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "ping", "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	var line string
	var err error
	for i := 0; i < 20; i++ { // the process may not be fully initialised yet
		if line, err = ReadCommandLine(uint32(cmd.Process.Pid)); err == nil && strings.Contains(strings.ToLower(line), "127.0.0.1") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil || !strings.Contains(strings.ToLower(line), "ping -n 30 127.0.0.1") {
		t.Fatalf("command line = %q, err = %v", line, err)
	}
}

func TestReadCommandLineOfMissingProcessFails(t *testing.T) {
	if line, err := ReadCommandLine(0x7FFFFFF0); err == nil {
		t.Fatalf("read %q from a process that does not exist", line)
	}
}
