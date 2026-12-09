package app_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/fake"
	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

var t0 = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

type rig struct {
	sink     *fake.Sink
	isolator *fake.Isolator
	killer   *fake.Killer
	pipeline *app.Pipeline
}

func canary() domain.Signal {
	return domain.Signal{Type: domain.CanaryModified, At: t0, PID: 1234, Image: `C:\Users\bob\evil.exe`}
}

func newRig(t *testing.T, doc domain.PolicyDoc, enr *fake.Enricher, sigs ...domain.Signal) rig {
	t.Helper()
	r := rig{sink: fake.NewSink(), isolator: &fake.Isolator{}, killer: &fake.Killer{}}
	deps := app.Deps{
		Source:        fake.NewSource(sigs...),
		Sink:          r.sink,
		Policy:        fake.NewPolicyStore(domain.Trust{}, doc),
		Isolator:      r.isolator,
		Killer:        r.killer,
		Clock:         fake.NewClock(t0),
		EnrichTimeout: 50 * time.Millisecond,
	}
	if enr != nil {
		deps.Enricher = enr
	}
	r.pipeline = app.NewPipeline(deps)
	return r
}

func (r rig) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := r.pipeline.Run(ctx); err != nil {
		t.Fatalf("pipeline: %v", err)
	}
}

func decisions(events []domain.AgentEvent) []domain.Decision {
	var out []domain.Decision
	for _, e := range events {
		if e.Type == domain.EventDecision && e.Decision != nil {
			out = append(out, *e.Decision)
		}
	}
	return out
}

func kinds(d domain.Decision) []domain.ActionKind {
	out := make([]domain.ActionKind, 0, len(d.Actions))
	for _, a := range d.Actions {
		out = append(out, a.Kind)
	}
	return out
}

func enforce(auto bool) domain.PolicyDoc {
	d := domain.DefaultPolicyDoc()
	d.Mode = "enforce"
	d.Response.AutoEnabled = auto
	return d
}

func TestShadowCanaryProducesWouldHaveIsolatedAndNoCalls(t *testing.T) {
	t.Parallel()
	r := newRig(t, domain.DefaultPolicyDoc(), nil, canary())
	r.run(t)

	ds := decisions(r.sink.Published())
	if len(ds) != 1 {
		t.Fatalf("got %d decisions, want 1", len(ds))
	}
	d := ds[0]
	if d.Level != domain.LevelCritical {
		t.Errorf("level = %v, want critical", d.Level)
	}
	idx := slices.IndexFunc(d.Actions, func(a domain.Action) bool { return a.Kind == domain.ActionLogWouldHave })
	if idx < 0 || !strings.Contains(d.Actions[idx].Detail, "isolate_full") {
		t.Errorf("want a would-have record that mentions isolate_full: %+v", d.Actions)
	}
	if n := len(r.isolator.Calls()) + len(r.killer.Kills()); n != 0 {
		t.Errorf("shadow mode made %d host-changing calls, want 0", n)
	}
}

func TestEnforceWithAutoOnActsThroughPorts(t *testing.T) {
	t.Parallel()
	r := newRig(t, enforce(true), nil, canary())
	r.run(t)

	if got := r.killer.Kills(); !slices.Equal(got, []uint32{1234}) {
		t.Errorf("kills = %v, want [1234]", got)
	}
	if got := r.isolator.Calls(); !slices.Equal(got, []string{"cut_smb", "isolate_full"}) {
		t.Errorf("isolator calls = %v, want [cut_smb isolate_full]", got)
	}
	ds := decisions(r.sink.Published())
	if len(ds) != 1 || !slices.Contains(kinds(ds[0]), domain.ActionIsolateFull) {
		t.Errorf("decision must record the executed actions: %+v", ds)
	}
}

func TestEnforceWithAutoOffOnlyRequestsApproval(t *testing.T) {
	t.Parallel()
	r := newRig(t, enforce(false), nil, canary())
	r.run(t)

	if n := len(r.isolator.Calls()) + len(r.killer.Kills()); n != 0 {
		t.Errorf("auto off made %d host-changing calls, want 0", n)
	}
	ds := decisions(r.sink.Published())
	if len(ds) != 1 || !slices.Contains(kinds(ds[0]), domain.ActionRequestApproval) {
		t.Errorf("want request_approval: %+v", ds)
	}
}

func TestBelowHighProducesSignalEventButNoDecision(t *testing.T) {
	t.Parallel()
	weak := domain.Signal{Type: domain.BackupServiceStopped, At: t0, PID: 77}
	r := newRig(t, enforce(true), nil, weak)
	r.run(t)

	events := r.sink.Published()
	if len(events) != 1 || events[0].Type != domain.EventSignal || events[0].Signal == nil ||
		events[0].Signal.Type != domain.BackupServiceStopped {
		t.Fatalf("want exactly the signal event: %+v", events)
	}
	if len(r.isolator.Calls()) != 0 || len(r.killer.Kills()) != 0 {
		t.Error("a weak signal must not act")
	}
}

func TestEventsStayInOutboxWhenSinkIsOffline(t *testing.T) {
	t.Parallel()
	r := newRig(t, domain.DefaultPolicyDoc(), nil, canary())
	r.sink.SetOnline(false)
	r.run(t)

	if got := len(r.sink.Published()); got != 0 {
		t.Errorf("offline sink published %d events", got)
	}
	out := r.sink.Outbox()
	if len(out) != 2 {
		t.Fatalf("outbox has %d events, want signal + decision", len(out))
	}
	if len(decisions(out)) != 1 {
		t.Errorf("the decision must be queued in the outbox: %+v", out)
	}
	ids := map[string]bool{}
	for _, e := range out {
		if e.ID == "" || ids[e.ID] {
			t.Errorf("event ids must be unique and non-empty: %+v", out)
		}
		ids[e.ID] = true
	}
}

func TestEnricherTimeoutDoesNotBlockDetection(t *testing.T) {
	t.Parallel()
	slow := &fake.Enricher{Fn: func(ctx context.Context, s domain.Signal) (domain.Signal, error) {
		<-ctx.Done() // never answers in time
		return s, ctx.Err()
	}}
	r := newRig(t, domain.DefaultPolicyDoc(), slow, canary())
	start := time.Now()
	r.run(t)

	if time.Since(start) > 3*time.Second {
		t.Error("slow enricher stalled the pipeline")
	}
	if ds := decisions(r.sink.Published()); len(ds) != 1 || ds[0].Level != domain.LevelCritical {
		t.Errorf("unenriched canary must still decide Critical: %+v", ds)
	}
}

func TestEnricherCanMarkSignalAllowed(t *testing.T) {
	t.Parallel()
	allow := &fake.Enricher{Fn: func(_ context.Context, s domain.Signal) (domain.Signal, error) {
		s.Allowed = true
		return s, nil
	}}
	r := newRig(t, domain.DefaultPolicyDoc(), allow, canary())
	r.run(t)

	if ds := decisions(r.sink.Published()); len(ds) != 0 {
		t.Errorf("allowlisted process must not raise a decision: %+v", ds)
	}
}
