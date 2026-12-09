package app_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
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
	audit    *fake.Audit
	pipeline *app.Pipeline
}

func canary() domain.Signal {
	return domain.Signal{Type: domain.CanaryModified, At: t0, PID: 1234, Image: `C:\Users\bob\evil.exe`}
}

func newRig(t *testing.T, doc domain.PolicyDoc, enr *fake.Enricher, sigs ...domain.Signal) rig {
	t.Helper()
	r := rig{sink: fake.NewSink(), isolator: &fake.Isolator{}, killer: &fake.Killer{}, audit: &fake.Audit{}}
	deps := app.Deps{
		Source:        fake.NewSource(sigs...),
		Sink:          r.sink,
		Policy:        fake.NewPolicyStore(domain.Trust{}, doc),
		Isolator:      r.isolator,
		Killer:        r.killer,
		Audit:         r.audit,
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

func signedPolicy(t *testing.T, priv ed25519.PrivateKey, seq int64, mutate func(*domain.PolicyDoc)) []byte {
	t.Helper()
	d := domain.DefaultPolicyDoc()
	d.Version = seq
	mutate(&d)
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(domain.EnvelopePayload{
		Kind: domain.KindPolicy, TenantID: "t1", Target: "*", Seq: seq,
		IssuedAt: t0, ExpiresAt: t0.Add(10 * time.Minute), Body: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(domain.Envelope{
		Payload: payload,
		Sigs:    []domain.Signature{{Kid: "k1", Sig: ed25519.Sign(priv, payload)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A policy applied while the pipeline runs takes effect on the next signal,
// with no restart, and the evidence already accumulated is kept.
func TestHotReloadAppliesNewThresholdsKeepingState(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := domain.Trust{TenantID: "t1", AgentID: "a1", Keys: map[string]ed25519.PublicKey{"k1": pub}}
	store := fake.NewPolicyStore(trust, domain.DefaultPolicyDoc())
	store.SetNow(t0)
	lower := signedPolicy(t, priv, 2, func(d *domain.PolicyDoc) {
		d.Thresholds.High = 60
	})

	// The second signal arrives after a lower-threshold policy is applied.
	calls := 0
	hook := &fake.Enricher{Fn: func(_ context.Context, s domain.Signal) (domain.Signal, error) {
		calls++
		if calls == 2 {
			if err := store.Apply(lower); err != nil {
				t.Errorf("apply: %v", err)
			}
		}
		return s, nil
	}}
	first := domain.Signal{Type: domain.BackupServiceStopped, At: t0, PID: 77}
	second := domain.Signal{Type: domain.AgentTamper, At: t0, PID: 78}
	sink := fake.NewSink()
	audit := &fake.Audit{}
	p := app.NewPipeline(app.Deps{
		Source: fake.NewSource(first, second), Enricher: hook, Sink: sink,
		Policy: store, Clock: fake.NewClock(t0), Audit: audit,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Run(ctx); err != nil {
		t.Fatal(err)
	}

	// 36 + 49 combine to 67: Medium with High=70, High with High=60. Only the
	// accumulated first signal can lift the second one over the line.
	ds := decisions(sink.Published())
	if len(ds) != 1 || ds[0].Level != domain.LevelHigh || ds[0].Score != 67 {
		t.Fatalf("want one High decision with score 67 after reload, got %+v", ds)
	}
	es := audit.Entries()
	// The second signal is itself a tamper signal, so it is audited too.
	if len(es) != 3 || es[0].Kind != "policy_applied" || es[0].Detail["version"] != "2" ||
		es[1].Kind != "agent_tamper" || es[2].Kind != "would_have_acted" {
		t.Fatalf("want policy_applied v2, agent_tamper, would_have_acted, got %+v", es)
	}
}

func auditKinds(a *fake.Audit) []string {
	var out []string
	for _, e := range a.Entries() {
		out = append(out, e.Kind)
	}
	return out
}

func TestAuditRecordsDecisionThatWouldHaveActed(t *testing.T) {
	t.Parallel()
	r := newRig(t, domain.DefaultPolicyDoc(), nil, canary())
	r.run(t)
	es := r.audit.Entries()
	if len(es) != 1 || es[0].Kind != "would_have_acted" {
		t.Fatalf("want one would_have_acted entry, got %+v", es)
	}
	d := es[0].Detail
	if d["level"] != "critical" || d["score"] != "100" || !strings.Contains(d["actions"], "isolate_full") {
		t.Errorf("detail lacks the decision: %+v", d)
	}
}

func TestAuditRecordsTamperSignals(t *testing.T) {
	t.Parallel()
	tamper := domain.Signal{Type: domain.AgentTamper, At: t0, PID: 9}
	r := newRig(t, domain.DefaultPolicyDoc(), nil, tamper)
	r.run(t)
	if got := auditKinds(r.audit); !slices.Equal(got, []string{"agent_tamper"}) {
		t.Fatalf("audit kinds = %v, want [agent_tamper]", got)
	}
}

func TestAuditStaysEmptyForQuietTraffic(t *testing.T) {
	t.Parallel()
	weak := domain.Signal{Type: domain.BackupServiceStopped, At: t0, PID: 77}
	r := newRig(t, domain.DefaultPolicyDoc(), nil, weak)
	r.run(t)
	if got := auditKinds(r.audit); len(got) != 0 {
		t.Fatalf("unexpected audit entries: %v", got)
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
