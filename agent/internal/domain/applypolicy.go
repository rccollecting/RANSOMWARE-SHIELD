package domain

import (
	"errors"
	"time"

	"ransomware-shield/contracts/policyguard"
)

// ErrGuardrail means a correctly signed policy broke an embedded limit. A
// valid signature is not enough: the limits live in the binary.
var ErrGuardrail = errors.New("policy: violates embedded guardrails")

// Result is the outcome of ApplyPolicy. When Accepted is false, Policy and Seq
// are the ones already in force, untouched.
type Result struct {
	Accepted   bool
	Policy     PolicyDoc
	Seq        int64
	Err        error
	Violations []policyguard.Violation
}

// ApplyPolicy is the pure receive path for a policy envelope: signature,
// tenant, kind, anti-replay and freshness (VerifyEnvelope), then the
// guardrails. Any failure rejects the whole policy.
func ApplyPolicy(raw []byte, t Trust, now time.Time, current PolicyDoc, lastSeq int64) Result {
	reject := func(err error, vs []policyguard.Violation) Result {
		return Result{Policy: current, Seq: lastSeq, Err: err, Violations: vs}
	}
	p, err := VerifyEnvelope(raw, t, lastSeq, now)
	if err != nil {
		return reject(err, nil)
	}
	doc, err := decodePolicy(p)
	if err != nil {
		return reject(err, nil)
	}
	if vs := Violations(doc); len(vs) != 0 {
		return reject(ErrGuardrail, vs)
	}
	return Result{Accepted: true, Policy: doc, Seq: p.Seq}
}

// Violations checks doc against the limits compiled into the binary. The
// document has no say over them.
func Violations(doc PolicyDoc) []policyguard.Violation {
	return policyguard.Validate(toGuard(doc))
}

func toGuard(d PolicyDoc) policyguard.Policy {
	g := policyguard.Policy{
		Canaries:   policyguard.Canaries{Enabled: len(d.Canaries) > 0, Locations: d.Canaries},
		Thresholds: policyguard.Thresholds{High: d.Thresholds.High, Critical: d.Thresholds.Critical},
		Caps:       d.Weights,
		Decay:      policyguard.Decay{HalfLifeSeconds: d.Decay.HalfLifeSeconds, WindowSeconds: d.Decay.WindowSeconds},
	}
	for _, a := range d.Allowlist {
		g.Allowlist = append(g.Allowlist, policyguard.AllowItem(a))
	}
	return g
}
