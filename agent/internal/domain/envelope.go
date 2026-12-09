package domain

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"
)

// Envelope is the signed wire envelope (design 4.6). It is JSON compatible
// with the generated SignedEnvelope: the domain cannot import generated code,
// so it keeps its own copy of the shape. Payload is the exact signed bytes.
type Envelope struct {
	Payload []byte      `json:"payload"`
	Sigs    []Signature `json:"sigs"`
}

// Signature is one Ed25519 signature over the exact payload bytes.
type Signature struct {
	Kid string `json:"kid"`
	Sig []byte `json:"sig"`
}

// EnvelopeKind is the closed set of envelope types. There is no "update".
type EnvelopeKind string

// Envelope kinds.
const (
	KindPolicy     EnvelopeKind = "policy"
	KindCommand    EnvelopeKind = "command"
	KindKillswitch EnvelopeKind = "killswitch"
	KindIntel      EnvelopeKind = "intel"
	// KindRules carries detection rules (command-line sabotage patterns), signed
	// by the platform key.
	KindRules EnvelopeKind = "rules"
)

// EnvelopePayload is the decoded, verified content of an envelope.
type EnvelopePayload struct {
	Kind      EnvelopeKind    `json:"kind"`
	TenantID  string          `json:"tenant_id"`
	Target    string          `json:"target"` // agent id or "*"
	Seq       int64           `json:"seq"`
	IssuedAt  time.Time       `json:"issued_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	Body      json.RawMessage `json:"body,omitempty"`
}

// ClockTolerance is the allowed clock skew in both directions.
const ClockTolerance = 5 * time.Minute

// Envelope rejection reasons, matched with errors.Is.
var (
	ErrMalformed    = errors.New("envelope: malformed")
	ErrNoSignatures = errors.New("envelope: no signatures")
	ErrBadSignature = errors.New("envelope: no valid signature from a pinned tenant key")
	ErrUnknownKind  = errors.New("envelope: unknown kind")
	ErrWrongTenant  = errors.New("envelope: other tenant")
	ErrWrongTarget  = errors.New("envelope: other target")
	ErrReplay       = errors.New("envelope: seq not greater than last applied")
	ErrExpired      = errors.New("envelope: expired")
	ErrNotYetValid  = errors.New("envelope: issued in the future")
)

// Trust is what the agent pinned at enrollment: its identity and the public
// keys of its tenant, by kid. Keys of any other kid are ignored.
type Trust struct {
	TenantID string
	AgentID  string
	Keys     map[string]ed25519.PublicKey
}

// VerifyEnvelope checks signature, kind, tenant, target, anti-replay and
// freshness of raw at now, and returns the payload. Nothing in the payload is
// trusted before the signature is verified over the exact payload bytes.
func VerifyEnvelope(raw []byte, t Trust, lastSeq int64, now time.Time) (EnvelopePayload, error) {
	p, err := verifySigned(raw, t)
	if err != nil {
		return EnvelopePayload{}, err
	}
	if p.Seq <= lastSeq {
		return EnvelopePayload{}, ErrReplay
	}
	if now.After(p.ExpiresAt.Add(ClockTolerance)) {
		return EnvelopePayload{}, ErrExpired
	}
	if p.IssuedAt.After(now.Add(ClockTolerance)) {
		return EnvelopePayload{}, ErrNotYetValid
	}
	return p, nil
}

// VerifyStored re-verifies an envelope kept on disk: signature, kind, tenant
// and target, but not expiry or seq, because a stored envelope is old by
// design and its seq was checked when it was accepted.
func VerifyStored(raw []byte, t Trust) (EnvelopePayload, error) { return verifySigned(raw, t) }

// verifySigned does every check that does not depend on time or on the last
// applied seq. A cached policy is re-verified with it: it is old by design.
func verifySigned(raw []byte, t Trust) (EnvelopePayload, error) {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return EnvelopePayload{}, ErrMalformed
	}
	if len(env.Sigs) == 0 {
		return EnvelopePayload{}, ErrNoSignatures
	}
	if !anyValidSignature(env, t) {
		return EnvelopePayload{}, ErrBadSignature
	}
	var p EnvelopePayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		return EnvelopePayload{}, ErrMalformed
	}
	switch p.Kind {
	case KindPolicy, KindCommand, KindKillswitch, KindIntel, KindRules:
	default:
		return EnvelopePayload{}, ErrUnknownKind
	}
	if p.TenantID != t.TenantID {
		return EnvelopePayload{}, ErrWrongTenant
	}
	if p.Target != "*" && p.Target != t.AgentID {
		return EnvelopePayload{}, ErrWrongTarget
	}
	return p, nil
}

// anyValidSignature accepts when at least one signature verifies under the
// pinned key of its kid. Unknown kids are skipped, never an error.
func anyValidSignature(env Envelope, t Trust) bool {
	for _, s := range env.Sigs {
		key, ok := t.Keys[s.Kid]
		if !ok || len(key) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(key, env.Payload, s.Sig) {
			return true
		}
	}
	return false
}
