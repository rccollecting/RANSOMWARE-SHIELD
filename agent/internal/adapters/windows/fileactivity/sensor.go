//go:build windows

// Package fileactivity connects the ETW Kernel-File parser to the pure file
// activity aggregator (app.FileActivity) and emits domain signals.
package fileactivity

import (
	"sync"

	"ransomware-shield/agent/internal/adapters/windows/etw"
	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

// Sensor turns Kernel-File records into mass_file_modification,
// extension_change_burst and ransom_note_created signals.
type Sensor struct {
	mu     sync.Mutex
	parser *etw.FileParser
	agg    *app.FileActivity
	vols   etw.VolumeMap
	emit   func(domain.Signal)
}

// New returns a sensor. emit must not block (it runs on the ETW consumer
// thread); onDegraded, when set, is called with the cumulative number of
// evicted path mappings as eviction pressure grows, so the owner can report
// the sensor as degraded (an attacker may be flooding creates to blind it).
func New(vols etw.VolumeMap, emit func(domain.Signal), onDegraded func(totalEvictions uint64)) *Sensor {
	return newWithCap(vols, emit, onDegraded, 0)
}

func newWithCap(vols etw.VolumeMap, emit func(domain.Signal), onDegraded func(uint64), capacity int) *Sensor {
	p := etw.NewFileParser()
	if capacity > 0 {
		p = etw.NewFileParserWithCapacity(capacity)
	}
	if onDegraded != nil {
		p.SetPressureHandler(onDegraded)
	}
	return &Sensor{parser: p, agg: app.NewFileActivity(app.DefaultFileActivityConfig()), vols: vols, emit: emit}
}

// Handle is an etw.Handler: it parses r and aggregates the resulting event.
func (s *Sensor) Handle(r etw.Record) {
	s.mu.Lock()
	ev, ok := s.parser.Parse(r)
	s.mu.Unlock()
	if ok {
		s.HandleEvent(ev)
	}
}

// HandleEvent aggregates one typed event.
func (s *Sensor) HandleEvent(ev etw.FileEvent) {
	s.mu.Lock()
	findings := s.agg.Observe(toObservation(ev, s.vols))
	s.mu.Unlock()
	for _, f := range findings {
		s.emit(f.Signal)
	}
}

// ProcessEnded drops the state of a PID so a reused PID starts clean.
func (s *Sensor) ProcessEnded(pid uint32) {
	s.mu.Lock()
	s.agg.Forget(pid)
	s.mu.Unlock()
}

func toObservation(ev etw.FileEvent, vols etw.VolumeMap) app.FileObservation {
	o := app.FileObservation{PID: ev.PID, At: ev.At, Path: vols.ToDOS(ev.Path), OldPath: vols.ToDOS(ev.OldPath)}
	switch ev.Op {
	case etw.FileCreate:
		o.Op = app.FileCreate
	case etw.FileWrite:
		o.Op = app.FileWrite
	case etw.FileRename:
		o.Op = app.FileRename
	case etw.FileDelete:
		o.Op = app.FileDelete
	}
	return o
}
