package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/domain"
)

// Bounds on what one agent message may carry. They protect the database from
// a compromised agent: every field the agent controls has a ceiling.
const (
	maxEventBytes      = 256 << 10
	maxSignalsPerEvent = 256
	maxDetailsBytes    = 4 << 10
	maxDeadLetterBytes = 64 << 10
	maxFieldLen        = 1024
	maxKindLen         = 64
	maxListLen         = 256
	maxCauseLen        = 512
	maxClaimedLen      = 64
	subjectTokens      = 3 // evt.<agent>.<type>
)

// IngestStore persists what the ingest accepts. Every method runs inside the
// tenant it is given.
type IngestStore interface {
	// SaveEvent stores the signals or decision of ev for the agent and returns
	// how many rows were new. It returns domain.ErrNotFound for an agent that
	// is not a host of the tenant.
	SaveEvent(ctx context.Context, tenant, agent string, ev contracts.AgentEvent) (int, error)
	AuditRejection(ctx context.Context, tenant, action, target string, payload map[string]any) error
	DeadLetter(ctx context.Context, tenant string, d domain.DeadLetter) error
}

// IngestStats are the counters of one Ingest.
type IngestStats struct {
	Stored, Duplicates, Mismatches, Rejected, Ignored, DeadLettered int64
}

// Ingest validates agent events and stores them under the identity of the
// credential they arrived with: the tenant is the NATS account the message
// came through and the agent is the subject token. Whatever the payload
// claims is only cross-checked.
type Ingest struct {
	Store IngestStore
	Log   *slog.Logger

	stored, duplicates, mismatches, rejected, ignored, deadLettered atomic.Int64
}

// Stats returns a snapshot of the counters.
func (in *Ingest) Stats() IngestStats {
	return IngestStats{
		Stored: in.stored.Load(), Duplicates: in.duplicates.Load(), Mismatches: in.mismatches.Load(),
		Rejected: in.rejected.Load(), Ignored: in.ignored.Load(), DeadLettered: in.deadLettered.Load(),
	}
}

func (in *Ingest) log() *slog.Logger {
	if in.Log != nil {
		return in.Log
	}
	return slog.Default()
}

// Process handles one message of the tenant's EVENTS stream. A nil error
// means the message is finished (stored, duplicate or rejected as poison) and
// must be acked; a non-nil error is transient and the message must not be
// acked.
func (in *Ingest) Process(ctx context.Context, tenant, subject string, data []byte) error {
	ev, agent, rej := parseEvent(tenant, subject, data)
	if rej != nil {
		return in.reject(ctx, tenant, subject, rej)
	}
	if ev.Type != contracts.AgentEventTypeSignal && ev.Type != contracts.AgentEventTypeDecision {
		in.ignored.Add(1) // response and audit events are persisted by their own slices
		return nil
	}
	n, err := in.Store.SaveEvent(ctx, tenant, agent, ev)
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return in.reject(ctx, tenant, subject, &rejection{reason: "unknown_agent"})
	case err != nil:
		return err
	case n == 0:
		in.duplicates.Add(1)
	default:
		in.stored.Add(1)
	}
	return nil
}

// DeadLetter records a message that exhausted its deliveries, with its
// payload bounded. A failure is returned so the caller keeps the message.
func (in *Ingest) DeadLetter(ctx context.Context, tenant, subject, msgID string, data []byte, deliveries int, cause error) error {
	if len(data) > maxDeadLetterBytes {
		data = data[:maxDeadLetterBytes]
	}
	d := domain.DeadLetter{Subject: subject, MsgID: msgID, Deliveries: deliveries, Payload: data}
	if cause != nil {
		d.Cause = clip(cause.Error(), maxCauseLen)
	}
	if err := in.Store.DeadLetter(ctx, tenant, d); err != nil {
		return err
	}
	in.deadLettered.Add(1)
	in.log().Error("ingest dead letter", "tenant", tenant, "subject", subject, "deliveries", deliveries)
	return nil
}

// rejection is a message that will never be valid: it is acked and counted,
// not retried.
type rejection struct {
	reason   string
	mismatch bool
	claimed  map[string]any
}

func (in *Ingest) reject(ctx context.Context, tenant, subject string, r *rejection) error {
	if r.mismatch {
		payload := map[string]any{"reason": r.reason, "claimed": r.claimed}
		if err := in.Store.AuditRejection(ctx, tenant, domain.ActionIngestMismatch, clip(subject, maxFieldLen), payload); err != nil {
			return err // cannot record the attempt right now: retry rather than lose the evidence
		}
		in.mismatches.Add(1)
	} else {
		in.rejected.Add(1)
	}
	in.log().Warn("ingest rejected", "tenant", tenant, "subject", clip(subject, maxFieldLen), "reason", r.reason)
	return nil
}

// parseEvent decodes and validates one message. tenant and the agent in the
// subject are the credential's identity.
func parseEvent(tenant, subject string, data []byte) (contracts.AgentEvent, string, *rejection) {
	var ev contracts.AgentEvent
	tokens := strings.Split(subject, ".")
	if len(tokens) != subjectTokens || tokens[0] != "evt" || !domain.ValidUUID(tokens[1]) {
		return ev, "", &rejection{reason: "bad_subject"}
	}
	agent, kind := tokens[1], tokens[2]
	if len(data) > maxEventBytes {
		return ev, "", &rejection{reason: "oversize"}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ev); err != nil {
		return ev, "", &rejection{reason: "invalid_json"}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ev, "", &rejection{reason: "trailing_data"}
	}
	if !ev.Type.Valid() || string(ev.Type) != kind {
		return ev, "", &rejection{reason: "type_subject_mismatch"}
	}
	if ev.AgentId != agent || (ev.TenantId != nil && *ev.TenantId != tenant) {
		claimed := map[string]any{"agent_id": clip(ev.AgentId, maxClaimedLen), "event_id": clip(ev.Id, maxClaimedLen)}
		if ev.TenantId != nil {
			claimed["tenant_id"] = clip(*ev.TenantId, maxClaimedLen)
		}
		return ev, "", &rejection{reason: "claimed_identity_differs", mismatch: true, claimed: claimed}
	}
	if reason := validateBody(ev); reason != "" {
		return ev, "", &rejection{reason: reason}
	}
	return ev, agent, nil
}

func validateBody(ev contracts.AgentEvent) string {
	if !domain.ValidUUID(ev.Id) || ev.Ts.IsZero() {
		return "bad_event_header"
	}
	switch ev.Type {
	case contracts.AgentEventTypeSignal:
		return validateSignals(ev.Signals)
	case contracts.AgentEventTypeDecision:
		return validateDecision(ev.Decision)
	case contracts.AgentEventTypeResponse:
		if ev.Response == nil || (ev.Response.Result != nil && !ev.Response.Result.Valid()) {
			return "bad_response"
		}
	case contracts.AgentEventTypeAudit:
		if ev.Audit == nil || tooLong(ev.Audit.Action) || tooLong(ev.Audit.Detail) {
			return "bad_audit"
		}
	}
	return ""
}

func validateSignals(sigs *[]contracts.Signal) string {
	if sigs == nil || len(*sigs) == 0 || len(*sigs) > maxSignalsPerEvent {
		return "bad_signal_count"
	}
	for _, s := range *sigs {
		if !domain.ValidUUID(s.Id) || s.Ts.IsZero() || s.Kind == "" || len(s.Kind) > maxKindLen ||
			tooLong(s.Path) || tooLong(s.ProcessPath) {
			return "bad_signal"
		}
		if s.Details != nil {
			if raw, err := json.Marshal(*s.Details); err != nil || len(raw) > maxDetailsBytes {
				return "signal_details_too_large"
			}
		}
	}
	return ""
}

func validateDecision(d *contracts.Decision) string {
	if d == nil || !domain.ValidUUID(d.Id) || d.Ts.IsZero() || !d.Level.Valid() || !d.Mode.Valid() || d.Score < 0 {
		return "bad_decision"
	}
	if (d.PreviousLevel != nil && !d.PreviousLevel.Valid()) ||
		(d.Actions != nil && len(*d.Actions) > maxListLen) || (d.Contributors != nil && len(*d.Contributors) > maxListLen) {
		return "bad_decision"
	}
	return ""
}

func tooLong(s *string) bool { return s != nil && len(*s) > maxFieldLen }

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// RetryDelay is how long a failed message waits before its next delivery:
// exponential and capped, so a database or bus outage is not hammered.
func RetryDelay(delivery int) time.Duration {
	steps := []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}
	if delivery < 1 {
		delivery = 1
	}
	if delivery > len(steps) {
		delivery = len(steps)
	}
	return steps[delivery-1]
}
