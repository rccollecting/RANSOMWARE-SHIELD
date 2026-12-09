//go:build windows

package etw

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

type fakeSession struct {
	done    chan struct{}
	stopped bool
	mu      sync.Mutex
}

func newFakeSession() *fakeSession { return &fakeSession{done: make(chan struct{})} }

func (f *fakeSession) Done() <-chan struct{} { return f.done }
func (f *fakeSession) Err() error            { return errors.New("session lost") }
func (f *fakeSession) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.stopped {
		f.stopped = true
		close(f.done)
	}
	return nil
}
func (f *fakeSession) isStopped() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopped
}

func TestSuperviseRecreatesDroppedSessionAndEmitsTamper(t *testing.T) {
	var (
		mu       sync.Mutex
		sessions []*fakeSession
	)
	started := make(chan *fakeSession, 4)
	start := func() (session, error) {
		s := newFakeSession()
		mu.Lock()
		sessions = append(sessions, s)
		mu.Unlock()
		started <- s
		return s, nil
	}
	signals := make(chan domain.Signal, 4)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		errc <- supervise(ctx, start, func(s domain.Signal) { signals <- s }, func() time.Time { return now }, time.Millisecond)
	}()

	first := <-started
	_ = first.Stop() // an attacker or a crash kills the session

	select {
	case sig := <-signals:
		if sig.Type != domain.AgentTamper || !sig.At.Equal(now) {
			t.Fatalf("signal = %+v", sig)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no agent_tamper signal after session drop")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("session was not recreated")
	}

	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("supervise err = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for i, s := range sessions {
		if !s.isStopped() {
			t.Errorf("session %d left running after shutdown", i)
		}
	}
}

func TestSuperviseRetriesWhenStartFails(t *testing.T) {
	calls := 0
	ready := make(chan struct{})
	start := func() (session, error) {
		calls++
		if calls < 3 {
			return nil, errors.New("access denied")
		}
		close(ready)
		return newFakeSession(), nil
	}
	var (
		mu     sync.Mutex
		tamper int
	)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		errc <- supervise(ctx, start, func(domain.Signal) { mu.Lock(); tamper++; mu.Unlock() }, time.Now, time.Millisecond)
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("never recovered from start failures")
	}
	cancel()
	<-errc
	mu.Lock()
	defer mu.Unlock()
	if tamper == 0 {
		t.Error("start failures should surface as agent_tamper")
	}
}
