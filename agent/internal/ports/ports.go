// Package ports declares the interfaces the agent core needs from the outside
// world (design 12). Adapters implement them; the domain never imports them.
package ports

import (
	"context"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// SignalSource emits normalized signals until ctx is done or it fails.
type SignalSource interface {
	Run(ctx context.Context, out chan<- domain.Signal) error
}

// Enricher adds process identity (hash, signer, allowlist verdict) to a
// signal. The pipeline gives it a short deadline and falls back to the raw
// signal when it fails or is late.
type Enricher interface {
	Enrich(ctx context.Context, s domain.Signal) (domain.Signal, error)
}

// Isolator changes the host network state.
type Isolator interface {
	CutSMB(ctx context.Context, r domain.IsolationRequest) error
	IsolateFull(ctx context.Context, r domain.IsolationRequest) error
	Release(ctx context.Context, c domain.VerifiedCommand) error
	State(ctx context.Context) (domain.IsolationState, error)
}

// ProcessKiller ends a process tree.
type ProcessKiller interface {
	KillTree(ctx context.Context, pid uint32, reason string) error
}

// PolicyStore holds the policy in force. Apply verifies and validates a
// signed envelope (domain.ApplyPolicy) and swaps the policy atomically.
type PolicyStore interface {
	Current() domain.PolicyDoc
	Apply(envelope []byte) error
}

// EventSink publishes events; real implementations are backed by an outbox so
// Publish succeeds while the server is unreachable.
type EventSink interface {
	Publish(ctx context.Context, e domain.AgentEvent) error
}

// Clock is the source of time.
type Clock interface {
	Now() time.Time
}

// AuditEntry is one record of the local audit log. Entries form a hash chain:
// Hash covers the entry and PrevHash, so any edit or removal is detectable.
type AuditEntry struct {
	Seq      uint64            `json:"seq"`
	ID       string            `json:"id"`
	At       time.Time         `json:"at"`
	Kind     string            `json:"kind"`
	Detail   map[string]string `json:"detail,omitempty"`
	PrevHash string            `json:"prev_hash"`
	Hash     string            `json:"hash"`
}

// AuditLog is the append-only local audit (break-glass, tamper, policy
// rejections and reductions). It has no way to delete or edit entries.
type AuditLog interface {
	Append(kind string, detail map[string]string) (AuditEntry, error)
}
