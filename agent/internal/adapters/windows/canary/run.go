package canary

import (
	"context"
	"time"

	"ransomware-shield/agent/internal/domain"
)

const (
	defaultVerifyEvery   = 60 * time.Second
	defaultMaintainEvery = 5 * time.Minute
)

// Run deploys the canaries, then turns events into signals until ctx ends.
// Every VerifyEvery it re-hashes the canaries (the backstop for events the
// stream missed) and every MaintainEvery it rotates, restores and rescans.
func (s *Sensor) Run(ctx context.Context, events <-chan FileEvent, out chan<- domain.Signal) error {
	if _, err := s.Deploy(); err != nil {
		return err
	}
	verify := time.NewTicker(orDefault(s.cfg.VerifyEvery, defaultVerifyEvery))
	maintain := time.NewTicker(orDefault(s.cfg.MaintainEvery, defaultMaintainEvery))
	defer verify.Stop()
	defer maintain.Stop()
	s.pointWatcher()
	var watched <-chan FileEvent
	if s.cfg.Watch != nil {
		watched = s.cfg.Watch.Events()
	}
	delayed := make(chan FileEvent, 64)
	grace := orDefault(s.cfg.WatchGrace, defaultWatchGrace)
	emit := func(sig domain.Signal) bool {
		select {
		case out <- sig:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-events:
			if !ok {
				return nil
			}
			if sig, hit := s.Handle(ev); hit && !emit(sig) {
				return ctx.Err()
			}
		case ev := <-watched:
			// Hold the PID-less event so its ETW twin, if any, is seen first.
			time.AfterFunc(grace, func() {
				select {
				case delayed <- ev:
				case <-ctx.Done():
				}
			})
		case ev := <-delayed:
			if sig, hit := s.Handle(ev); hit && !emit(sig) {
				return ctx.Err()
			}
		case <-verify.C:
			for _, sig := range s.Verify() {
				if !emit(sig) {
					return ctx.Err()
				}
			}
		case <-maintain.C:
			if err := s.Maintain(); err != nil {
				return err
			}
			s.pointWatcher()
		}
	}
}

func orDefault(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}
