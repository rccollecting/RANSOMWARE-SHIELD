package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/domain"
)

const (
	ingTenantA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	ingTenantB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	ingAgent1  = "11111111-1111-4111-8111-111111111111"
	ingAgent2  = "22222222-2222-4222-8222-222222222222"
	ingEventID = "6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d"
)

type fakeIngestStore struct {
	saved     []ingSaved
	audits    []ingAudit
	dead      []domain.DeadLetter
	insertN   int // rows reported as inserted; -1 means "all signals"
	saveErr   error
	deadErr   error
	auditFail error
}

type ingSaved struct {
	tenant, agent string
	ev            contracts.AgentEvent
}

type ingAudit struct {
	tenant, action, target string
	payload                map[string]any
}

func (f *fakeIngestStore) SaveEvent(_ context.Context, tenant, agent string, ev contracts.AgentEvent) (int, error) {
	if f.saveErr != nil {
		return 0, f.saveErr
	}
	f.saved = append(f.saved, ingSaved{tenant, agent, ev})
	if f.insertN >= 0 {
		return f.insertN, nil
	}
	if ev.Signals != nil {
		return len(*ev.Signals), nil
	}
	return 1, nil
}

func (f *fakeIngestStore) AuditRejection(_ context.Context, tenant, action, target string, payload map[string]any) error {
	f.audits = append(f.audits, ingAudit{tenant, action, target, payload})
	return f.auditFail
}

func (f *fakeIngestStore) DeadLetter(_ context.Context, _ string, d domain.DeadLetter) error {
	if f.deadErr != nil {
		return f.deadErr
	}
	f.dead = append(f.dead, d)
	return nil
}

func newIngestFake() *fakeIngestStore { return &fakeIngestStore{insertN: -1} }

func signalEvent(mut func(m map[string]any)) []byte {
	m := map[string]any{
		"id": ingEventID, "type": "signal", "ts": "2026-12-08T10:00:00Z", "agent_id": ingAgent1,
		"signals": []any{map[string]any{"id": ingEventID, "ts": "2026-12-08T10:00:00Z", "kind": "canary_touch", "weight": 40}},
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func TestIngestAttributesByCredentialNotPayload(t *testing.T) {
	cases := []struct {
		name string
		mut  func(m map[string]any)
	}{
		{"payload names another tenant", func(m map[string]any) { m["tenant_id"] = ingTenantB }},
		{"payload names another agent", func(m map[string]any) { m["agent_id"] = ingAgent2 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := newIngestFake()
			in := &Ingest{Store: st}
			if err := in.Process(context.Background(), ingTenantA, "evt."+ingAgent1+".signal", signalEvent(c.mut)); err != nil {
				t.Fatalf("a poison message must be acked (nil error), got %v", err)
			}
			if len(st.saved) != 0 {
				t.Fatalf("mismatching event was stored: %+v", st.saved)
			}
			if len(st.audits) != 1 || st.audits[0].action != "ingest_attribution_mismatch" || st.audits[0].tenant != ingTenantA {
				t.Fatalf("audits = %+v, want one ingest_attribution_mismatch in the credential's tenant", st.audits)
			}
			if got := in.Stats().Mismatches; got != 1 {
				t.Errorf("mismatch counter = %d, want 1", got)
			}
		})
	}
}

func TestIngestStoresUnderTheCredentialIdentity(t *testing.T) {
	st := newIngestFake()
	in := &Ingest{Store: st}
	// A matching tenant_id claim is only cross-checked, never used.
	data := signalEvent(func(m map[string]any) { m["tenant_id"] = ingTenantA })
	if err := in.Process(context.Background(), ingTenantA, "evt."+ingAgent1+".signal", data); err != nil {
		t.Fatal(err)
	}
	if len(st.saved) != 1 || st.saved[0].tenant != ingTenantA || st.saved[0].agent != ingAgent1 {
		t.Fatalf("saved = %+v, want one event for %s/%s", st.saved, ingTenantA, ingAgent1)
	}
	if s := in.Stats(); s.Stored != 1 || s.Mismatches != 0 {
		t.Errorf("stats = %+v", s)
	}
}

func TestIngestRejectsMalformedMessagesWithoutRetry(t *testing.T) {
	big := make([]any, maxSignalsPerEvent+1)
	for i := range big {
		big[i] = map[string]any{"id": fmt.Sprintf("%08d-0000-4000-8000-000000000000", i), "ts": "2026-12-08T10:00:00Z", "kind": "k", "weight": 1}
	}
	sig := func(extra map[string]any) []any {
		s := map[string]any{"id": ingEventID, "ts": "2026-12-08T10:00:00Z", "kind": "canary_touch", "weight": 40}
		for k, v := range extra {
			s[k] = v
		}
		return []any{s}
	}
	cases := []struct {
		name    string
		subject string
		data    []byte
	}{
		{"unknown field", "evt." + ingAgent1 + ".signal", signalEvent(func(m map[string]any) { m["is_admin"] = true })},
		{"unknown nested field", "evt." + ingAgent1 + ".signal", signalEvent(func(m map[string]any) { m["signals"] = sig(map[string]any{"tenant": "x"}) })},
		{"not json", "evt." + ingAgent1 + ".signal", []byte("{nope")},
		{"trailing data", "evt." + ingAgent1 + ".signal", append(signalEvent(nil), []byte(` {"x":1}`)...)},
		{"oversize", "evt." + ingAgent1 + ".signal", signalEvent(func(m map[string]any) { m["signals"] = sig(map[string]any{"path": strings.Repeat("a", maxEventBytes)}) })},
		{"too many signals", "evt." + ingAgent1 + ".signal", signalEvent(func(m map[string]any) { m["signals"] = big })},
		{"details too large", "evt." + ingAgent1 + ".signal", signalEvent(func(m map[string]any) {
			m["signals"] = sig(map[string]any{"details": map[string]any{"blob": strings.Repeat("a", maxDetailsBytes)}})
		})},
		{"no signals", "evt." + ingAgent1 + ".signal", signalEvent(func(m map[string]any) { delete(m, "signals") })},
		{"type differs from subject", "evt." + ingAgent1 + ".decision", signalEvent(nil)},
		{"bad subject", "evt." + ingAgent1, signalEvent(nil)},
		{"agent in subject is not a uuid", "evt.not-a-uuid.signal", signalEvent(func(m map[string]any) { m["agent_id"] = "not-a-uuid" })},
		{"event id not a uuid", "evt." + ingAgent1 + ".signal", signalEvent(func(m map[string]any) { m["id"] = "x" })},
		{"decision with unknown level", "evt." + ingAgent1 + ".decision", signalEvent(func(m map[string]any) {
			m["type"] = "decision"
			delete(m, "signals")
			m["decision"] = map[string]any{"id": ingEventID, "ts": "2026-12-08T10:00:00Z", "level": "apocalyptic", "mode": "shadow", "score": 1}
		})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := newIngestFake()
			in := &Ingest{Store: st}
			if err := in.Process(context.Background(), ingTenantA, c.subject, c.data); err != nil {
				t.Fatalf("malformed message must not be retried, got %v", err)
			}
			if len(st.saved) != 0 {
				t.Fatalf("malformed message was stored")
			}
			if got := in.Stats().Rejected; got != 1 {
				t.Errorf("rejected counter = %d, want 1", got)
			}
		})
	}
}

func TestIngestStoresDecisionAndIgnoresUnpersistedTypes(t *testing.T) {
	st := newIngestFake()
	in := &Ingest{Store: st}
	dec := signalEvent(func(m map[string]any) {
		m["type"] = "decision"
		delete(m, "signals")
		m["decision"] = map[string]any{"id": ingEventID, "ts": "2026-12-08T10:00:00Z", "level": "high", "mode": "shadow", "score": 72.5, "would_act": true}
	})
	if err := in.Process(context.Background(), ingTenantA, "evt."+ingAgent1+".decision", dec); err != nil {
		t.Fatal(err)
	}
	if len(st.saved) != 1 || st.saved[0].ev.Decision == nil || st.saved[0].ev.Decision.Level != contracts.LevelHigh {
		t.Fatalf("decision not stored: %+v", st.saved)
	}
	resp := signalEvent(func(m map[string]any) {
		m["type"] = "response"
		delete(m, "signals")
		m["response"] = map[string]any{"result": "killed"}
	})
	if err := in.Process(context.Background(), ingTenantA, "evt."+ingAgent1+".response", resp); err != nil {
		t.Fatal(err)
	}
	if len(st.saved) != 1 {
		t.Errorf("response events are not persisted before 1.18b, saved = %d", len(st.saved))
	}
	if s := in.Stats(); s.Stored != 1 || s.Ignored != 1 {
		t.Errorf("stats = %+v, want 1 stored and 1 ignored", s)
	}
}

func TestIngestRedeliveryIsCountedAsDuplicate(t *testing.T) {
	st := newIngestFake()
	st.insertN = 0 // the unique key already holds every row
	in := &Ingest{Store: st}
	if err := in.Process(context.Background(), ingTenantA, "evt."+ingAgent1+".signal", signalEvent(nil)); err != nil {
		t.Fatal(err)
	}
	if s := in.Stats(); s.Duplicates != 1 || s.Stored != 0 {
		t.Errorf("stats = %+v, want 1 duplicate and 0 stored", s)
	}
}

func TestIngestTransientStoreErrorsAreRetried(t *testing.T) {
	st := newIngestFake()
	st.saveErr = errors.New("connection refused")
	in := &Ingest{Store: st}
	err := in.Process(context.Background(), ingTenantA, "evt."+ingAgent1+".signal", signalEvent(nil))
	if err == nil {
		t.Fatal("a store failure must surface so the message is not acked")
	}
	if s := in.Stats(); s.Stored != 0 || s.Rejected != 0 {
		t.Errorf("stats = %+v: a transient failure is neither stored nor rejected", s)
	}
}

func TestIngestUnknownAgentIsRejectedNotRetried(t *testing.T) {
	st := newIngestFake()
	st.saveErr = domain.ErrNotFound
	in := &Ingest{Store: st}
	if err := in.Process(context.Background(), ingTenantA, "evt."+ingAgent1+".signal", signalEvent(nil)); err != nil {
		t.Fatalf("unknown agent must be acked, got %v", err)
	}
	if s := in.Stats(); s.Rejected != 1 {
		t.Errorf("stats = %+v", s)
	}
}

func TestIngestDeadLetterRecordsWhatIsGivenUp(t *testing.T) {
	st := newIngestFake()
	in := &Ingest{Store: st}
	data := signalEvent(nil)
	err := in.DeadLetter(context.Background(), ingTenantA, "evt."+ingAgent1+".signal", "msg-1", data, 10, errors.New("db down"))
	if err != nil {
		t.Fatal(err)
	}
	if len(st.dead) != 1 {
		t.Fatalf("dead letters = %d, want 1", len(st.dead))
	}
	d := st.dead[0]
	if d.Subject != "evt."+ingAgent1+".signal" || d.MsgID != "msg-1" || d.Deliveries != 10 || d.Cause != "db down" || string(d.Payload) != string(data) {
		t.Errorf("dead letter = %+v", d)
	}
	if got := in.Stats().DeadLettered; got != 1 {
		t.Errorf("dead-letter counter = %d", got)
	}
	// A failing dead-letter store is reported, never swallowed.
	st.deadErr = errors.New("db down")
	if err := in.DeadLetter(context.Background(), ingTenantA, "s", "m", data, 10, errors.New("x")); err == nil {
		t.Error("a failed dead-letter write must be reported")
	}
}

func TestIngestDeadLetterBoundsThePayload(t *testing.T) {
	st := newIngestFake()
	in := &Ingest{Store: st}
	huge := []byte(strings.Repeat("a", maxDeadLetterBytes*2))
	if err := in.DeadLetter(context.Background(), ingTenantA, "s", "m", huge, 10, errors.New("x")); err != nil {
		t.Fatal(err)
	}
	if got := len(st.dead[0].Payload); got != maxDeadLetterBytes {
		t.Errorf("stored payload = %d bytes, want the cap %d", got, maxDeadLetterBytes)
	}
}

func TestRetryDelayGrowsAndIsCapped(t *testing.T) {
	if got := RetryDelay(1); got != time.Second {
		t.Errorf("RetryDelay(1) = %v, want 1s", got)
	}
	if RetryDelay(4) <= RetryDelay(2) {
		t.Errorf("delay does not grow: %v then %v", RetryDelay(2), RetryDelay(4))
	}
	if got := RetryDelay(10); got != 5*time.Minute {
		t.Errorf("RetryDelay(10) = %v, want the 5m cap", got)
	}
	if got := RetryDelay(0); got != time.Second {
		t.Errorf("RetryDelay(0) = %v, want the first step", got)
	}
}
