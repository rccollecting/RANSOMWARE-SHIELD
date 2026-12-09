// Package vss probes the number of volume shadow copies and signals a drop,
// a classic ransomware sabotage step (design 4.2, recovery state probe).
package vss

import (
	"context"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// DefaultInterval is the probe period from the design.
// It is 60 s because each probe spawns a process.
const DefaultInterval = 60 * time.Second

// ProbeTimeout is the hard limit for one probe.
const ProbeTimeout = 10 * time.Second

// PowerShellPath builds the absolute powershell.exe path under the system
// directory, so a SYSTEM service never resolves binaries through PATH.
func PowerShellPath(systemDir string) string {
	return systemDir + `\WindowsPowerShell\v1.0\powershell.exe`
}

// Detector turns successive counts into shadow_copy_count_drop signals.
type Detector struct {
	prev int
	have bool
}

// Observe records a count and reports a signal when it dropped.
func (d *Detector) Observe(n int, at time.Time) (domain.Signal, bool) {
	prev, had := d.prev, d.have
	d.prev, d.have = n, true
	if had && n < prev {
		return domain.Signal{Type: domain.ShadowCopyCountDrop, At: at}, true
	}
	return domain.Signal{}, false
}

// Source polls Count every Interval and implements ports.SignalSource.
type Source struct {
	Interval time.Duration
	Count    func(ctx context.Context) (int, error)
	Now      func() time.Time
}

// Run polls until ctx is done. Probe errors are skipped, never fatal.
func (s Source) Run(ctx context.Context, out chan<- domain.Signal) error {
	iv := s.Interval
	if iv <= 0 {
		iv = DefaultInterval
	}
	now := s.Now
	if now == nil {
		now = time.Now
	}
	var d Detector
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		if n, err := s.Count(ctx); err == nil {
			if sig, ok := d.Observe(n, now()); ok {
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
