package natsx_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"ransomware-shield/agent/internal/adapters/fake"
	"ransomware-shield/agent/internal/adapters/natsx"
	"ransomware-shield/agent/internal/adapters/store"
	"ransomware-shield/agent/internal/domain"
)

type published struct{ subject, msgID string }

// fakeBus records publishes in order and fails on demand.
type fakeBus struct {
	mu     sync.Mutex
	sent   []published
	failAt int // fail the Nth publish call (1-based); 0 = never
	calls  int
	down   bool // every publish fails
	reqs   []request
	reply  func(subject string, data []byte) ([]byte, error)
}

func (b *fakeBus) Publish(_ context.Context, subject, msgID string, _ []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.down || (b.failAt != 0 && b.calls == b.failAt) {
		return errors.New("bus down")
	}
	b.sent = append(b.sent, published{subject, msgID})
	return nil
}

// request is one Request call seen by the bus.
type request struct {
	subject string
	data    []byte
}

func (b *fakeBus) Request(_ context.Context, subject string, data []byte) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reqs = append(b.reqs, request{subject, data})
	if b.reply == nil {
		return nil, errors.New("bus down")
	}
	return b.reply(subject, data)
}

func uuid(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", i) }

func queue(t *testing.T, n int) (*store.Outbox, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	ob := s.Outbox()
	for i := 1; i <= n; i++ {
		err := ob.Publish(context.Background(), domain.AgentEvent{ID: uuid(i), Type: domain.EventSignal, At: at,
			Signal: &domain.Signal{Type: domain.CanaryModified, At: at}})
		if err != nil {
			t.Fatal(err)
		}
	}
	return ob, s
}

func newChannel(bus natsx.Bus, ob natsx.Outbox) *natsx.Channel {
	return &natsx.Channel{
		AgentID: agentID, Bus: bus, Outbox: ob, Batch: 8,
		Policy: fake.NewPolicyStore(domain.Trust{}, doc("shadow")),
	}
}

func TestDrainSendsInOrderWithEventIDAsMsgID(t *testing.T) {
	ob, _ := queue(t, 20)
	bus := &fakeBus{}
	n, err := newChannel(bus, ob).Drain(context.Background())
	if err != nil || n != 20 {
		t.Fatalf("Drain = %d, %v", n, err)
	}
	for i, p := range bus.sent {
		if p.msgID != uuid(i+1) || p.subject != "evt."+agentID+".signal" {
			t.Fatalf("sent[%d] = %+v", i, p)
		}
	}
	if rest, _ := ob.Pending(100); len(rest) != 0 {
		t.Errorf("%d entries still queued after PubAck", len(rest))
	}
}

func TestDrainStopsAtFirstFailureAndKeepsOrder(t *testing.T) {
	ob, _ := queue(t, 5)
	bus := &fakeBus{failAt: 3}
	n, err := newChannel(bus, ob).Drain(context.Background())
	if err == nil || n != 2 {
		t.Fatalf("Drain = %d, %v; want 2 sent and an error", n, err)
	}
	rest, _ := ob.Pending(100)
	if len(rest) != 3 || rest[0].ID != uuid(3) || rest[0].Attempts != 1 || rest[1].Attempts != 0 {
		t.Fatalf("queue after failure = %+v", rest)
	}
	// The bus is back: the failed entry goes first, nothing is sent twice.
	if n, err := newChannel(bus, ob).Drain(context.Background()); err != nil || n != 3 {
		t.Fatalf("second Drain = %d, %v", n, err)
	}
	var ids []string
	for _, p := range bus.sent {
		ids = append(ids, p.msgID)
	}
	want := []string{uuid(1), uuid(2), uuid(3), uuid(4), uuid(5)}
	if fmt.Sprint(ids) != fmt.Sprint(want) {
		t.Errorf("delivery order = %v, want %v", ids, want)
	}
}

func TestDrainDropsAnUnmappableEntryWithoutBlockingTheQueue(t *testing.T) {
	ob, s := queue(t, 2)
	// An event with no body can never be sent; it sits between two good ones.
	if err := ob.Publish(context.Background(), domain.AgentEvent{ID: uuid(99), Type: domain.EventSignal, At: at}); err != nil {
		t.Fatal(err)
	}
	if err := ob.Publish(context.Background(), domain.AgentEvent{ID: uuid(3), Type: domain.EventSignal, At: at,
		Signal: &domain.Signal{Type: domain.CanaryModified, At: at}}); err != nil {
		t.Fatal(err)
	}
	_ = s
	var dropped []error
	ch := newChannel(&fakeBus{}, ob)
	ch.OnError = func(err error) { dropped = append(dropped, err) }
	n, err := ch.Drain(context.Background())
	if err != nil || n != 3 {
		t.Fatalf("Drain = %d, %v; want the 3 good entries sent", n, err)
	}
	if len(dropped) != 1 || !errors.Is(dropped[0], natsx.ErrUnmappable) {
		t.Errorf("dropped = %v", dropped)
	}
	if rest, _ := ob.Pending(100); len(rest) != 0 {
		t.Errorf("poison entry left in the queue: %+v", rest)
	}
}

func TestDrainHonoursCancellation(t *testing.T) {
	ob, _ := queue(t, 3)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	bus := &fakeBus{}
	if n, err := newChannel(bus, ob).Drain(ctx); err == nil || n != 0 || len(bus.sent) != 0 {
		t.Errorf("Drain on a cancelled context = %d, %v, sent %d", n, err, len(bus.sent))
	}
}
