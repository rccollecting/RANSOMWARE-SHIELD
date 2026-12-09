//go:build windows

package proc

import (
	"strconv"
	"sync/atomic"

	"ransomware-shield/agent/internal/adapters/windows/etw"
	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

// CommandLineReader returns the command line of a running process.
type CommandLineReader func(pid uint32) (string, error)

// Sensor reads the command line of every started process and emits the
// signals the current rule set matches. It holds no attack strings: the rules
// are data, loaded and verified by the caller, and can be swapped at runtime.
type Sensor struct {
	rules      atomic.Pointer[app.CmdRuleSet]
	read       CommandLineReader
	emit       func(domain.Signal)
	unreadable atomic.Uint64
}

// New returns a sensor. emit must not block (it runs on the ETW consumer
// thread). A nil read uses ReadCommandLine.
func New(rules *app.CmdRuleSet, read CommandLineReader, emit func(domain.Signal)) *Sensor {
	if read == nil {
		read = ReadCommandLine
	}
	s := &Sensor{read: read, emit: emit}
	s.rules.Store(rules)
	return s
}

// SetRules swaps the rule set (policy bundle hot reload).
func (s *Sensor) SetRules(rules *app.CmdRuleSet) { s.rules.Store(rules) }

// Unreadable counts process starts whose command line could not be read,
// mostly short-lived processes that exited first. A high rate is a blind spot
// (design [NV] race); the Security 4688 fallback covers it where audited.
func (s *Sensor) Unreadable() uint64 { return s.unreadable.Load() }

// Handle is an etw.Handler for Kernel-Process records.
func (s *Sensor) Handle(r etw.Record) {
	if ev, ok := etw.ParseProcess(r); ok {
		s.HandleProcess(ev)
	}
}

// HandleProcess inspects one process event; only starts matter.
func (s *Sensor) HandleProcess(ev etw.ProcessEvent) {
	if ev.Kind != etw.ProcessStarted {
		return
	}
	line, err := s.read(ev.PID)
	if err != nil {
		s.unreadable.Add(1)
		return
	}
	for _, f := range s.rules.Load().Match(line) {
		sig := domain.Signal{
			Type: f.Type, At: ev.At, PID: ev.PID, Image: ev.Image,
			Evidence: domain.NewEvidence("rule", f.Rule, "child_pid", strconv.FormatUint(uint64(ev.PID), 10)),
		}
		if f.Attribute == app.AttributeParent && ev.ParentPID != 0 {
			// The tool is only the instrument; the actor is its creator.
			sig.PID, sig.Image = ev.ParentPID, ""
		}
		s.emit(sig)
	}
}
