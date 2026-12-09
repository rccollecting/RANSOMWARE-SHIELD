//go:build windows

package etw

import (
	"context"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// session is what supervise needs from a running session (Session satisfies it).
type session interface {
	Done() <-chan struct{}
	Err() error
	Stop() error
}

// Supervise keeps the session alive until ctx is done. Every time the session
// dies (or cannot start) it emits an agent_tamper signal through emit and
// recreates the session after retryEvery, so a killed session is both
// reported and restored (design: ETW session drop is tamper evidence).
func Supervise(ctx context.Context, cfg Config, h Handler, emit func(domain.Signal), now func() time.Time) error {
	start := func() (session, error) { return Start(cfg, h) }
	return supervise(ctx, start, emit, now, 2*time.Second)
}

func supervise(ctx context.Context, start func() (session, error), emit func(domain.Signal), now func() time.Time, retryEvery time.Duration) error {
	tamper := func() {
		emit(domain.Signal{Type: domain.AgentTamper, At: now()})
	}
	for {
		s, err := start()
		if err == nil {
			select {
			case <-ctx.Done():
				_ = s.Stop()
				return ctx.Err()
			case <-s.Done():
				_ = s.Stop()
			}
		}
		// Reaching here means the session failed to start or died on its own.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		tamper()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(retryEvery):
		}
	}
}
