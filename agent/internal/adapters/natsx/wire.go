// Package natsx is the agent side of the NATS channel: wss with mTLS, user
// JWT and nkey signature, the outbox sender, the heartbeat and the policy
// fetch. It never imports the server; the wire shapes come from the shared
// contracts.
package natsx

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	contracts "ransomware-shield/contracts/gen/go"

	"ransomware-shield/agent/internal/adapters/store"
	"ransomware-shield/agent/internal/domain"
)

// ErrUnmappable marks an outbox entry that can never be sent as it is. The
// sender drops it rather than let it block the queue forever.
var ErrUnmappable = errors.New("natsx: outbox entry cannot be mapped to the wire")

// auditEntry is the shape the audit log queues (ports.AuditEntry as JSON).
type auditEntry struct {
	ID     string            `json:"id"`
	At     time.Time         `json:"at"`
	Kind   string            `json:"kind"`
	Detail map[string]string `json:"detail"`
}

// EncodeEntry maps one outbox entry to its NATS subject and the wire JSON
// (contracts.AgentEvent). The event id is the signal or decision id too, so a
// redelivery stays one row. The signal weight and the decision mode come from
// the policy in force when the entry is sent.
func EncodeEntry(agentID string, doc domain.PolicyDoc, e store.Entry) (string, []byte, error) {
	ev := contracts.AgentEvent{AgentId: agentID, Id: e.ID}
	switch e.Subject {
	case store.SubjectEvent:
		var src domain.AgentEvent
		if err := json.Unmarshal(e.Payload, &src); err != nil {
			return "", nil, fmt.Errorf("%w: %v", ErrUnmappable, err)
		}
		ev.Ts = src.At
		switch {
		case src.Type == domain.EventSignal && src.Signal != nil:
			ev.Type = contracts.AgentEventTypeSignal
			sig := wireSignal(e.ID, src.Signal, doc)
			ev.Signals = &[]contracts.Signal{sig}
		case src.Type == domain.EventDecision && src.Decision != nil:
			ev.Type = contracts.AgentEventTypeDecision
			d := wireDecision(e.ID, src.Decision, doc)
			ev.Decision = &d
		default:
			return "", nil, fmt.Errorf("%w: event %q has no body", ErrUnmappable, src.Type)
		}
	case store.SubjectAudit:
		var src auditEntry
		if err := json.Unmarshal(e.Payload, &src); err != nil {
			return "", nil, fmt.Errorf("%w: %v", ErrUnmappable, err)
		}
		detail, _ := json.Marshal(src.Detail)
		ev.Type, ev.Ts = contracts.AgentEventTypeAudit, src.At
		ev.Audit = &struct {
			Action *string `json:"action,omitempty"`
			Detail *string `json:"detail,omitempty"`
		}{Action: &src.Kind, Detail: strPtr(string(detail))}
	default:
		return "", nil, fmt.Errorf("%w: subject %q", ErrUnmappable, e.Subject)
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return "", nil, err
	}
	return "evt." + agentID + "." + string(ev.Type), data, nil
}

func wireSignal(id string, s *domain.Signal, doc domain.PolicyDoc) contracts.Signal {
	out := contracts.Signal{Id: id, Kind: string(s.Type), Ts: s.At, Weight: doc.Weights[string(s.Type)]}
	if s.PID != 0 {
		pid := int64(s.PID)
		out.Pid = &pid
	}
	out.ProcessPath = strPtr(s.Image)
	if len(s.Evidence) > 0 {
		details := make(map[string]any, len(s.Evidence))
		for k, v := range s.Evidence {
			details[k] = v
		}
		out.Details = &details
	}
	return out
}

func wireDecision(id string, d *domain.Decision, doc domain.PolicyDoc) contracts.Decision {
	prev := contracts.Level(d.Previous.String())
	mode := contracts.Mode(doc.Mode)
	out := contracts.Decision{Id: id, Ts: d.At, Score: float64(d.Score), Level: contracts.Level(d.Level.String()),
		PreviousLevel: &prev, Mode: mode}
	if len(d.Actions) > 0 {
		actions := make([]string, len(d.Actions))
		for i, a := range d.Actions {
			actions[i] = string(a.Kind)
		}
		out.Actions = &actions
		would := mode == contracts.Shadow
		out.WouldAct = &would
	}
	return out
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
