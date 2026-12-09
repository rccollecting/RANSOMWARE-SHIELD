package canary

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// syncedRoots is a RootDetector safe for concurrent use.
type syncedRoots struct {
	mu sync.Mutex
	r  []string
}

func (s *syncedRoots) set(r []string) { s.mu.Lock(); s.r = r; s.mu.Unlock() }
func (s *syncedRoots) Roots() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.r...)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRunRescansSyncRootsPeriodicallyAndRetiresWithoutSignal(t *testing.T) {
	roots := &syncedRoots{}
	r := newRig(t, func(c *Config) {
		c.Now = time.Now
		c.Roots = roots
		c.VerifyEvery = 5 * time.Millisecond
		c.MaintainEvery = 10 * time.Millisecond
		c.MuteWindow = time.Millisecond
	})
	out := make(chan domain.Signal, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.s.Run(ctx, make(chan FileEvent), out) }()

	waitFor(t, "initial deploy", func() bool { return len(r.s.Records()) == 2 })
	roots.set([]string{r.docs}) // the user turns on sync for Documents
	waitFor(t, "retirement of the Documents canary", func() bool {
		entries, _ := os.ReadDir(r.docs)
		return len(entries) == 0
	})
	time.Sleep(60 * time.Millisecond) // several verify and maintain ticks
	select {
	case sig := <-out:
		t.Fatalf("deliberate retirement raised %+v", sig)
	default:
	}
	if got := r.s.SkippedLocations(); len(got) != 1 || got[0].Reason != ReasonSynced {
		t.Errorf("skipped = %+v", got)
	}
}
