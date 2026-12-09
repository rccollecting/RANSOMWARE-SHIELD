package natsx_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"

	"ransomware-shield/agent/internal/adapters/natsx"
	"ransomware-shield/agent/internal/adapters/store"
	"ransomware-shield/agent/internal/domain"
)

const (
	agentID = "0b9b3d2e-7a0e-4f0e-9a43-1f2d3c4b5a69"
	evtID   = "5f0f2c3e-1d4b-4a8e-8f06-3b6f2f4f9a10"
)

var at = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func entry(t *testing.T, subject string, payload any) store.Entry {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return store.Entry{Seq: 1, ID: evtID, Subject: subject, Payload: raw}
}

// strict decodes like the server ingest does: unknown fields are an error.
func strict(t *testing.T, data []byte) contracts.AgentEvent {
	t.Helper()
	var ev contracts.AgentEvent
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		t.Fatalf("server would reject the payload: %v\n%s", err, data)
	}
	return ev
}

func doc(mode string) domain.PolicyDoc {
	d := domain.DefaultPolicyDoc()
	d.Mode = mode
	d.Weights = map[string]float64{"canary_modified": 40}
	return d
}

func TestEncodeSignalEvent(t *testing.T) {
	e := entry(t, store.SubjectEvent, domain.AgentEvent{ID: evtID, Type: domain.EventSignal, At: at,
		Signal: &domain.Signal{Type: domain.CanaryModified, At: at, PID: 4242, Image: `C:\x\evil.exe`,
			Evidence: map[string]string{"ops": "12"}}})
	subject, data, err := natsx.EncodeEntry(agentID, doc("shadow"), e)
	if err != nil {
		t.Fatal(err)
	}
	if subject != "evt."+agentID+".signal" {
		t.Errorf("subject = %q", subject)
	}
	ev := strict(t, data)
	if ev.AgentId != agentID || ev.Id != evtID || ev.Type != contracts.AgentEventTypeSignal || !ev.Ts.Equal(at) {
		t.Errorf("header = %+v", ev)
	}
	if ev.Signals == nil || len(*ev.Signals) != 1 {
		t.Fatalf("signals = %v", ev.Signals)
	}
	s := (*ev.Signals)[0]
	if s.Id != evtID || s.Kind != "canary_modified" || s.Weight != 40 || s.Pid == nil || *s.Pid != 4242 ||
		s.ProcessPath == nil || *s.ProcessPath != `C:\x\evil.exe` || (*s.Details)["ops"] != "12" {
		t.Errorf("signal = %+v", s)
	}
}

func TestEncodeSignalWithoutOptionalFields(t *testing.T) {
	e := entry(t, store.SubjectEvent, domain.AgentEvent{ID: evtID, Type: domain.EventSignal, At: at,
		Signal: &domain.Signal{Type: domain.SensorDegraded, At: at}})
	_, data, err := natsx.EncodeEntry(agentID, doc("shadow"), e)
	if err != nil {
		t.Fatal(err)
	}
	s := (*strict(t, data).Signals)[0]
	if s.Kind != "sensor_degraded" || s.Weight != 0 || s.Pid != nil || s.ProcessPath != nil || s.Details != nil {
		t.Errorf("signal = %+v", s)
	}
}

func TestEncodeDecisionEvent(t *testing.T) {
	e := entry(t, store.SubjectEvent, domain.AgentEvent{ID: evtID, Type: domain.EventDecision, At: at,
		Decision: &domain.Decision{At: at, Score: 77, Level: domain.LevelHigh, Previous: domain.LevelMedium,
			Actions: []domain.Action{{Kind: domain.ActionKillTree, PID: 7}, {Kind: domain.ActionOpenIncident}}}})
	subject, data, err := natsx.EncodeEntry(agentID, doc("shadow"), e)
	if err != nil {
		t.Fatal(err)
	}
	if subject != "evt."+agentID+".decision" {
		t.Errorf("subject = %q", subject)
	}
	d := strict(t, data).Decision
	if d == nil || d.Id != evtID || d.Score != 77 || d.Level != contracts.LevelHigh || d.Mode != contracts.Shadow ||
		d.PreviousLevel == nil || *d.PreviousLevel != contracts.LevelMedium || !*d.WouldAct ||
		len(*d.Actions) != 2 || (*d.Actions)[0] != "kill_tree" {
		t.Errorf("decision = %+v", d)
	}
}

func TestEncodeDecisionInEnforceModeIsNotWouldAct(t *testing.T) {
	e := entry(t, store.SubjectEvent, domain.AgentEvent{ID: evtID, Type: domain.EventDecision, At: at,
		Decision: &domain.Decision{At: at, Score: 90, Level: domain.LevelCritical, Previous: domain.LevelHigh}})
	_, data, err := natsx.EncodeEntry(agentID, doc("enforce"), e)
	if err != nil {
		t.Fatal(err)
	}
	d := strict(t, data).Decision
	if d.Mode != contracts.Enforce || (d.WouldAct != nil && *d.WouldAct) || d.Level != contracts.LevelCritical {
		t.Errorf("decision = %+v", d)
	}
}

func TestEncodeAuditEntry(t *testing.T) {
	e := entry(t, store.SubjectAudit, struct {
		Seq    uint64            `json:"seq"`
		ID     string            `json:"id"`
		At     time.Time         `json:"at"`
		Kind   string            `json:"kind"`
		Detail map[string]string `json:"detail"`
	}{1, evtID, at, "policy_rejected", map[string]string{"reason": "replay"}})
	subject, data, err := natsx.EncodeEntry(agentID, doc("shadow"), e)
	if err != nil {
		t.Fatal(err)
	}
	ev := strict(t, data)
	if subject != "evt."+agentID+".audit" || ev.Type != contracts.AgentEventTypeAudit ||
		*ev.Audit.Action != "policy_rejected" || *ev.Audit.Detail != `{"reason":"replay"}` {
		t.Errorf("subject %q audit %+v", subject, ev.Audit)
	}
}

func TestEncodeRejectsWhatItCannotMap(t *testing.T) {
	cases := map[string]store.Entry{
		"unknown subject":    {ID: evtID, Subject: "other", Payload: []byte(`{}`)},
		"garbage payload":    {ID: evtID, Subject: store.SubjectEvent, Payload: []byte(`not json`)},
		"event without body": entry(t, store.SubjectEvent, domain.AgentEvent{ID: evtID, Type: domain.EventSignal, At: at}),
	}
	for name, e := range cases {
		if _, _, err := natsx.EncodeEntry(agentID, doc("shadow"), e); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
