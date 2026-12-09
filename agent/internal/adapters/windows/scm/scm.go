// Package scm watches the state of backup and AV services and signals when
// one of them stops (design 4.2, backup_service_stopped). It polls read-only.
package scm

import (
	"context"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// State is a service run state reduced to what the detector needs.
type State uint8

// Service states.
const (
	Unknown State = iota
	Running
	Stopped
)

// DefaultServices are the backup and AV services watched by default.
var DefaultServices = []string{"VSS", "swprv", "wbengine", "WinDefend", "SDRSVC"}

// Detector emits a signal on a Running to Stopped transition of a watched
// service, unless allowed reports it as allowlisted maintenance.
type Detector struct {
	watched map[string]bool
	allowed func(name string) bool
	last    map[string]State
}

// NewDetector builds a detector. allowed may be nil.
func NewDetector(services []string, allowed func(string) bool) *Detector {
	w := make(map[string]bool, len(services))
	for _, s := range services {
		w[s] = true
	}
	return &Detector{watched: w, allowed: allowed, last: map[string]State{}}
}

// Observe records a state and reports a signal on a stop transition.
func (d *Detector) Observe(name string, st State, at time.Time) (domain.Signal, bool) {
	if !d.watched[name] {
		return domain.Signal{}, false
	}
	prev := d.last[name]
	d.last[name] = st
	if prev == Running && st == Stopped && (d.allowed == nil || !d.allowed(name)) {
		return domain.Signal{Type: domain.BackupServiceStopped, At: at}, true
	}
	return domain.Signal{}, false
}

// DefaultInterval is the poll period.
const DefaultInterval = 5 * time.Second

// Source polls services and implements ports.SignalSource.
type Source struct {
	Services []string
	Interval time.Duration
	Allowed  func(string) bool
	Query    func(ctx context.Context, name string) (State, error)
	Now      func() time.Time
}

// Run polls until ctx is done. Query errors are skipped.
func (s Source) Run(ctx context.Context, out chan<- domain.Signal) error {
	iv := s.Interval
	if iv <= 0 {
		iv = DefaultInterval
	}
	now := s.Now
	if now == nil {
		now = time.Now
	}
	d := NewDetector(s.Services, s.Allowed)
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		for _, n := range s.Services {
			st, err := s.Query(ctx, n)
			if err != nil {
				continue
			}
			if sig, ok := d.Observe(n, st, now()); ok {
				select {
				case out <- sig:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
