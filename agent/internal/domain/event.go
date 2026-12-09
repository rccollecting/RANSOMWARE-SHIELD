package domain

import "time"

// EventType names what an AgentEvent carries.
type EventType string

// Event types the pipeline emits.
const (
	EventSignal   EventType = "signal"
	EventDecision EventType = "decision"
)

// AgentEvent is one outbound event. ID is the dedup key.
type AgentEvent struct {
	ID       string
	Type     EventType
	At       time.Time
	Signal   *Signal
	Decision *Decision
}

// Decision is the recorded output of one level change: what the engine saw
// and what Decide chose. In shadow mode Actions holds only non-executable
// steps and a "would have done" record.
type Decision struct {
	At            time.Time
	Score         int
	Level         Level
	Previous      Level
	PID           uint32
	Image         string
	Contributions []Contribution
	Actions       []Action
}

// IsolationRequest asks an Isolator to cut or isolate the host.
type IsolationRequest struct {
	Reason string
}

// VerifiedCommand is a signed command that already passed VerifyEnvelope.
type VerifiedCommand struct {
	Seq  int64
	Body []byte
}

// IsolationState is the local network containment state (design 4.5).
type IsolationState string

// Isolation states.
const (
	IsolationNone     IsolationState = "none"
	IsolationSMBCut   IsolationState = "smb_cut"
	IsolationIsolated IsolationState = "isolated"
	IsolationReleased IsolationState = "releasing"
)
