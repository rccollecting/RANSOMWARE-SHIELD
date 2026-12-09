package app

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	"ransomware-shield/agent/internal/domain"
	"ransomware-shield/agent/internal/ports"
)

// DefaultEnrichTimeout bounds how long the pipeline waits for the enricher.
const DefaultEnrichTimeout = 300 * time.Millisecond

// signalBuffer is the capacity of the channel between sensors and scorer.
const signalBuffer = 256

// Deps are the ports the pipeline runs over. Enricher, Isolator and Killer
// are optional; without them signals stay raw and no action reaches the host.
type Deps struct {
	Source   ports.SignalSource
	Enricher ports.Enricher
	Sink     ports.EventSink
	Policy   ports.PolicyStore
	Isolator ports.Isolator
	Killer   ports.ProcessKiller
	Clock    ports.Clock

	Host          domain.HostProfile
	KillSwitch    domain.KillSwitch
	EnrichTimeout time.Duration // zero means DefaultEnrichTimeout
	// OnError receives non-fatal failures (publish, enrich, action). Optional.
	OnError func(error)
}

// Pipeline wires sensors to enricher to score to decider to sink, with a
// single goroutine owning the scoring engine.
type Pipeline struct {
	d      Deps
	engine *domain.Engine
	cfg    domain.Config // what the engine runs now, to detect a policy change
	nextID int
}

// NewPipeline builds a pipeline. The engine takes its parameters from the
// policy in force at construction; Decide reads the policy on every signal.
func NewPipeline(d Deps) *Pipeline {
	if d.EnrichTimeout <= 0 {
		d.EnrichTimeout = DefaultEnrichTimeout
	}
	cfg := d.Policy.Current().Config()
	return &Pipeline{d: d, engine: domain.NewEngine(cfg), cfg: cfg}
}

// Run consumes the source until it ends or ctx is done. Signals are scored
// one at a time, in order.
func (p *Pipeline) Run(ctx context.Context) error {
	signals := make(chan domain.Signal, signalBuffer)
	srcErr := make(chan error, 1)
	go func() {
		err := p.d.Source.Run(ctx, signals)
		close(signals)
		srcErr <- err
	}()
	for s := range signals {
		p.handle(ctx, s)
	}
	err := <-srcErr
	if err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		return nil
	}
	return err
}

func (p *Pipeline) handle(ctx context.Context, s domain.Signal) {
	now := p.d.Clock.Now()
	if s.At.IsZero() {
		s.At = now
	}
	s = p.enrich(ctx, s)
	p.publish(ctx, domain.AgentEvent{Type: domain.EventSignal, At: now, Signal: &s})

	doc := p.d.Policy.Current()
	p.reload(doc)
	a := p.engine.Observe(s, now)
	policy, err := doc.ToPolicy()
	if err != nil {
		policy = domain.DefaultPolicy() // fail safe: shadow, auto off
		p.report(err)
	}
	actions := domain.Decide(a, policy, p.d.Host, p.d.KillSwitch)
	if len(actions) == 0 {
		return
	}
	for i := range actions {
		if err := p.execute(ctx, actions[i]); err != nil {
			actions[i].Detail = "error: " + err.Error()
			p.report(err)
		}
	}
	p.publish(ctx, domain.AgentEvent{Type: domain.EventDecision, At: now, Decision: &domain.Decision{
		At: now, Score: a.Score, Level: a.Level, Previous: a.Previous, PID: a.PID,
		Image: a.Image, Contributions: a.Contributions, Actions: actions,
	}})
}

// reload hot-swaps the engine parameters when the policy in force produces a
// different config, keeping the evidence already accumulated. Only the
// scoring goroutine calls it, so the engine needs no locking.
func (p *Pipeline) reload(doc domain.PolicyDoc) {
	cfg := doc.Config()
	if reflect.DeepEqual(cfg, p.cfg) {
		return
	}
	p.engine.Reconfigure(cfg)
	p.cfg = cfg
}

// enrich returns the enriched signal, or the raw one when the enricher fails
// or misses its deadline: detection never waits on enrichment.
func (p *Pipeline) enrich(ctx context.Context, s domain.Signal) domain.Signal {
	if p.d.Enricher == nil {
		return s
	}
	ectx, cancel := context.WithTimeout(ctx, p.d.EnrichTimeout)
	defer cancel()
	out, err := p.d.Enricher.Enrich(ectx, s)
	if err != nil {
		p.report(fmt.Errorf("enrich %s: %w", s.Type, err))
		return s
	}
	return out
}

// execute runs one action that changes the host. Decide only returns such
// actions when policy allows it, so anything else is just recorded.
func (p *Pipeline) execute(ctx context.Context, a domain.Action) error {
	req := domain.IsolationRequest{Reason: "risk score critical"}
	switch a.Kind {
	case domain.ActionKillTree:
		if p.d.Killer != nil {
			return p.d.Killer.KillTree(ctx, a.PID, req.Reason)
		}
	case domain.ActionCutSMB:
		if p.d.Isolator != nil {
			return p.d.Isolator.CutSMB(ctx, req)
		}
	case domain.ActionIsolateFull:
		if p.d.Isolator != nil {
			return p.d.Isolator.IsolateFull(ctx, req)
		}
	}
	return nil
}

func (p *Pipeline) publish(ctx context.Context, e domain.AgentEvent) {
	p.nextID++
	e.ID = fmt.Sprintf("evt-%06d", p.nextID)
	if err := p.d.Sink.Publish(ctx, e); err != nil {
		p.report(fmt.Errorf("publish %s: %w", e.Type, err))
	}
}

func (p *Pipeline) report(err error) {
	if p.d.OnError != nil {
		p.d.OnError(err)
	}
}
