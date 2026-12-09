package natsx_test

import (
	"context"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
)

func (b *fakeBus) sentCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.sent)
}

func (b *fakeBus) heartbeats() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, r := range b.reqs {
		if r.subject == "hb."+agentID {
			n++
		}
	}
	return n
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRunSendsHeartbeatsAndDrainsTheOutbox(t *testing.T) {
	r := newHBRig(t)
	r.serve(contracts.HeartbeatReply{ServerTime: policyNow}, nil)
	ob, _ := queue(t, 3)
	r.ch.Outbox = ob
	r.ch.HeartbeatEvery, r.ch.DrainEvery = 20*time.Millisecond, 5*time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.ch.Run(ctx) }()
	waitFor(t, "the 3 events and 3 heartbeats", func() bool { return r.bus.sentCount() == 3 && r.bus.heartbeats() >= 3 })
	cancel()
	if err := <-done; err != nil {
		t.Errorf("Run = %v", err)
	}
}

func TestRunKeepsTheQueueWhileTheBusIsDownAndDeliversAfter(t *testing.T) {
	r := newHBRig(t)
	r.bus.down = true // publishes fail and requests have no reply
	ob, _ := queue(t, 4)
	r.ch.Outbox = ob
	r.ch.HeartbeatEvery, r.ch.DrainEvery, r.ch.MaxBackoff = 10*time.Millisecond, 5*time.Millisecond, 20*time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.ch.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	if n := r.bus.sentCount(); n != 0 {
		t.Fatalf("%d events sent through a bus that is down", n)
	}
	if pending, _ := ob.Pending(10); len(pending) != 4 {
		t.Fatalf("queue = %d entries while offline, want 4", len(pending))
	}

	r.bus.mu.Lock()
	r.bus.down = false
	r.bus.mu.Unlock()
	waitFor(t, "the queue to drain after the bus returns", func() bool {
		pending, _ := ob.Pending(10)
		return r.bus.sentCount() == 4 && len(pending) == 0
	})
}
