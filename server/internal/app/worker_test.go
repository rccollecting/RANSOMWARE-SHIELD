package app

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type sweepCall struct {
	tenant      string
	cutoff, now time.Time
}

type fakeSweeper struct {
	calls []sweepCall
	fail  map[string]bool
	lost  int
}

func (f *fakeSweeper) SweepLostHeartbeats(_ context.Context, tenant string, cutoff, now time.Time) (int, error) {
	f.calls = append(f.calls, sweepCall{tenant, cutoff, now})
	if f.fail[tenant] {
		return 0, errors.New("db down")
	}
	return f.lost, nil
}

func TestHeartbeatLostJobUsesTheInjectedClock(t *testing.T) {
	sw := &fakeSweeper{lost: 2}
	job := HeartbeatLostJob(sw, 15*time.Second, 4)
	if job.Name != "heartbeat_lost" {
		t.Errorf("job name = %q", job.Name)
	}
	if err := job.Run(context.Background(), ingTenantA, ctlNow); err != nil {
		t.Fatal(err)
	}
	want := ctlNow.Add(-60 * time.Second)
	if len(sw.calls) != 1 || sw.calls[0].tenant != ingTenantA || !sw.calls[0].cutoff.Equal(want) || !sw.calls[0].now.Equal(ctlNow) {
		t.Errorf("calls = %+v, want cutoff %v (4 missed beats of 15 s)", sw.calls, want)
	}
	// Other limits change the cutoff: the miss limit is real configuration.
	sw2 := &fakeSweeper{}
	_ = HeartbeatLostJob(sw2, 10*time.Second, 3).Run(context.Background(), ingTenantA, ctlNow)
	if got := ctlNow.Sub(sw2.calls[0].cutoff); got != 30*time.Second {
		t.Errorf("cutoff offset = %v, want 30s", got)
	}
}

func TestWorkerRunsEveryJobForEveryTenantAndIsolatesFailures(t *testing.T) {
	var mu sync.Mutex
	seen := map[string][]string{}
	mk := func(name string, failFor string) Job {
		return Job{Name: name, Run: func(_ context.Context, tenant string, now time.Time) error {
			mu.Lock()
			defer mu.Unlock()
			seen[tenant] = append(seen[tenant], name)
			if tenant == failFor {
				return errors.New("boom")
			}
			if !now.Equal(ctlNow) {
				t.Errorf("job saw %v, want the injected clock", now)
			}
			return nil
		}}
	}
	w := &Worker{
		Tenants: func(context.Context) ([]string, error) { return []string{ingTenantA, ingTenantB}, nil },
		Jobs:    []Job{mk("one", ingTenantA), mk("two", "")},
		Now:     func() time.Time { return ctlNow },
	}
	err := w.RunOnce(context.Background())
	if err == nil {
		t.Error("a failing job must be reported")
	}
	if len(seen[ingTenantB]) != 2 || len(seen[ingTenantA]) != 2 {
		t.Errorf("seen = %v: one tenant's failure must not skip other jobs or tenants", seen)
	}
}

func TestWorkerReportsTenantListFailure(t *testing.T) {
	w := &Worker{
		Tenants: func(context.Context) ([]string, error) { return nil, errors.New("db down") },
		Jobs:    []Job{{Name: "x", Run: func(context.Context, string, time.Time) error { t.Error("job ran without tenants"); return nil }}},
		Now:     time.Now,
	}
	if err := w.RunOnce(context.Background()); err == nil {
		t.Error("tenant listing failure must be reported")
	}
}

func TestWorkerRunTicksUntilCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	runs := 0
	w := &Worker{
		Tenants:  func(context.Context) ([]string, error) { return []string{ingTenantA}, nil },
		Jobs:     []Job{{Name: "x", Run: func(context.Context, string, time.Time) error { mu.Lock(); runs++; mu.Unlock(); return nil }}},
		Now:      time.Now,
		Interval: 10 * time.Millisecond,
	}
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	time.Sleep(120 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
	mu.Lock()
	defer mu.Unlock()
	if runs < 3 {
		t.Errorf("runs = %d, want several ticks", runs)
	}
}
