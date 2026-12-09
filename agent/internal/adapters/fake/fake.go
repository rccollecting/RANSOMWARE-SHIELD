// Package fake holds in-memory test doubles for the agent ports. They are
// used by pipeline tests and by the trace replay; nothing here touches the OS.
package fake

import (
	"context"
	"fmt"
	"sync"
	"time"

	"ransomware-shield/agent/internal/domain"
	"ransomware-shield/agent/internal/ports"
)

var (
	_ ports.SignalSource  = (*Source)(nil)
	_ ports.Enricher      = (*Enricher)(nil)
	_ ports.Isolator      = (*Isolator)(nil)
	_ ports.ProcessKiller = (*Killer)(nil)
	_ ports.PolicyStore   = (*PolicyStore)(nil)
	_ ports.EventSink     = (*Sink)(nil)
	_ ports.Clock         = (*Clock)(nil)
)

// Source emits a fixed list of signals and then returns.
type Source struct{ signals []domain.Signal }

// NewSource returns a Source for sigs.
func NewSource(sigs ...domain.Signal) *Source { return &Source{signals: sigs} }

// Run implements ports.SignalSource.
func (s *Source) Run(ctx context.Context, out chan<- domain.Signal) error {
	for _, sig := range s.signals {
		select {
		case out <- sig:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Enricher delegates to Fn; a nil Fn returns the signal unchanged.
type Enricher struct {
	Fn func(ctx context.Context, s domain.Signal) (domain.Signal, error)
}

// Enrich implements ports.Enricher.
func (e *Enricher) Enrich(ctx context.Context, s domain.Signal) (domain.Signal, error) {
	if e.Fn == nil {
		return s, nil
	}
	return e.Fn(ctx, s)
}

// Isolator records every call and never touches the network.
type Isolator struct {
	mu    sync.Mutex
	calls []string
}

// Calls returns the recorded calls in order: cut_smb, isolate_full, release.
func (i *Isolator) Calls() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]string(nil), i.calls...)
}

func (i *Isolator) record(call string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.calls = append(i.calls, call)
	return nil
}

// CutSMB implements ports.Isolator.
func (i *Isolator) CutSMB(context.Context, domain.IsolationRequest) error {
	return i.record("cut_smb")
}

// IsolateFull implements ports.Isolator.
func (i *Isolator) IsolateFull(context.Context, domain.IsolationRequest) error {
	return i.record("isolate_full")
}

// Release implements ports.Isolator.
func (i *Isolator) Release(context.Context, domain.VerifiedCommand) error {
	return i.record("release")
}

// State implements ports.Isolator from the recorded calls.
func (i *Isolator) State(context.Context) (domain.IsolationState, error) {
	state := domain.IsolationNone
	for _, c := range i.Calls() {
		switch c {
		case "cut_smb":
			state = domain.IsolationSMBCut
		case "isolate_full":
			state = domain.IsolationIsolated
		case "release":
			state = domain.IsolationNone
		}
	}
	return state, nil
}

// Killer records the PIDs it was asked to kill.
type Killer struct {
	mu    sync.Mutex
	kills []uint32
}

// Kills returns the recorded PIDs in order.
func (k *Killer) Kills() []uint32 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]uint32(nil), k.kills...)
}

// KillTree implements ports.ProcessKiller.
func (k *Killer) KillTree(_ context.Context, pid uint32, _ string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.kills = append(k.kills, pid)
	return nil
}

// Sink models an outbox-backed sink. While offline, events queue in the
// outbox; Publish still succeeds, like the real one.
type Sink struct {
	mu        sync.Mutex
	offline   bool
	published []domain.AgentEvent
	outbox    []domain.AgentEvent
}

// NewSink returns an online Sink.
func NewSink() *Sink { return &Sink{} }

// SetOnline switches the connection to the server.
func (s *Sink) SetOnline(online bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.offline = !online
}

// Published returns the events delivered while online.
func (s *Sink) Published() []domain.AgentEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]domain.AgentEvent(nil), s.published...)
}

// Outbox returns the events queued while offline.
func (s *Sink) Outbox() []domain.AgentEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]domain.AgentEvent(nil), s.outbox...)
}

// Publish implements ports.EventSink.
func (s *Sink) Publish(_ context.Context, e domain.AgentEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offline {
		s.outbox = append(s.outbox, e)
		return nil
	}
	s.published = append(s.published, e)
	return nil
}

// Clock is a manual clock.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a Clock at t.
func NewClock(t time.Time) *Clock { return &Clock{now: t} }

// Now implements ports.Clock.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward by d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// PolicyStore applies envelopes through domain.ApplyPolicy, exactly as the
// real store does: signature, anti-replay and guardrails, all or nothing.
type PolicyStore struct {
	mu      sync.Mutex
	trust   domain.Trust
	current domain.PolicyDoc
	seq     int64
	now     time.Time
	audit   ports.AuditLog
}

// SetAudit wires an audit log that records guardrail rejections.
func (p *PolicyStore) SetAudit(a ports.AuditLog) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.audit = a
}

// NewPolicyStore returns a store holding initial and pinned to trust.
func NewPolicyStore(trust domain.Trust, initial domain.PolicyDoc) *PolicyStore {
	return &PolicyStore{trust: trust, current: initial}
}

// SetNow fixes the time used to check envelope freshness.
func (p *PolicyStore) SetNow(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.now = t
}

// Current implements ports.PolicyStore.
func (p *PolicyStore) Current() domain.PolicyDoc {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current
}

// Seq returns the last applied envelope seq.
func (p *PolicyStore) Seq() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seq
}

// Apply implements ports.PolicyStore.
func (p *PolicyStore) Apply(envelope []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now
	if now.IsZero() {
		now = time.Now()
	}
	res := domain.ApplyPolicy(envelope, p.trust, now, p.current, p.seq)
	if !res.Accepted {
		if p.audit != nil {
			for _, v := range res.Violations {
				_, _ = p.audit.Append("policy_rejected_guardrail", map[string]string{"rule": v.Rule, "detail": v.Detail})
			}
		}
		if len(res.Violations) > 0 {
			return fmt.Errorf("%w: %v", res.Err, res.Violations)
		}
		return res.Err
	}
	p.current, p.seq = res.Policy, res.Seq
	return nil
}
