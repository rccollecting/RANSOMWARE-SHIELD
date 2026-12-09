package domain

import (
	"encoding/json"
	"errors"
	"time"

	"ransomware-shield/contracts/policyguard"
)

// ErrPolicyMode means the policy carries a mode other than shadow or enforce.
var ErrPolicyMode = errors.New("policy: unknown mode")

// Wire values of PolicyDoc.Mode.
const (
	modeShadow  = "shadow"
	modeEnforce = "enforce"
)

// PolicyDoc is policy v1 as carried in the envelope body (design 4.6). The
// numeric safety limits are NOT part of it: they live in the binary.
type PolicyDoc struct {
	Version  int64  `json:"version"`
	Mode     string `json:"mode"`
	Response struct {
		AutoEnabled bool `json:"auto_enabled"`
	} `json:"response"`
	Thresholds PolicyThresholds `json:"thresholds"`
	// Weights is the cap per signal type (0..1), the corroboration rule.
	Weights       map[string]float64 `json:"weights"`
	Decay         PolicyDecay        `json:"decay"`
	Allowlist     []PolicyAllow      `json:"allowlist"`
	Canaries      []string           `json:"canaries"`
	HostOverrides struct {
		Protected []string `json:"protected"`
	} `json:"host_overrides"`
	ServerIPs        []string `json:"server_ips"`
	MgmtIPs          []string `json:"mgmt_ips"`
	HeartbeatSeconds int      `json:"heartbeat_seconds"`
	KillswitchEpoch  int64    `json:"killswitch_epoch"`
}

// PolicyThresholds are the score levels. Medium is fixed in the binary and
// carried only for wire compatibility.
type PolicyThresholds struct {
	Medium   int `json:"medium"`
	High     int `json:"high"`
	Critical int `json:"critical"`
}

// PolicyDecay holds the half-life H and window W, in seconds.
type PolicyDecay struct {
	HalfLifeSeconds int `json:"half_life_seconds"`
	WindowSeconds   int `json:"window_seconds"`
}

// PolicyAllow is one allowlist entry: a SHA-256, or a signer plus path.
type PolicyAllow struct {
	SHA256 string `json:"sha256,omitempty"`
	Signer string `json:"signer,omitempty"`
	Path   string `json:"path,omitempty"`
}

// ToPolicy maps the document onto the runtime Policy that Decide reads.
func (d PolicyDoc) ToPolicy() (Policy, error) {
	p := Policy{AutoEnabled: d.Response.AutoEnabled}
	switch d.Mode {
	case modeShadow:
		p.Mode = ModeShadow
	case modeEnforce:
		p.Mode = ModeEnforce
	default:
		return Policy{}, ErrPolicyMode
	}
	for _, a := range d.Allowlist {
		p.Allowlist = append(p.Allowlist, AllowEntry(a))
	}
	return p, nil
}

// Config maps the document onto engine parameters, starting from the engine
// defaults so anything the policy omits keeps its default.
func (d PolicyDoc) Config() Config {
	cfg := DefaultConfig()
	cfg.High = d.Thresholds.High
	cfg.Critical = d.Thresholds.Critical
	cfg.HalfLife = time.Duration(d.Decay.HalfLifeSeconds) * time.Second
	cfg.Window = time.Duration(d.Decay.WindowSeconds) * time.Second
	for name, c := range d.Weights {
		typ := SignalType(name)
		if w, ok := cfg.Weights[typ]; ok && typ != CanaryModified {
			w.Cap = c
			cfg.Weights[typ] = w
		}
	}
	return cfg
}

// Loaded is the outcome of loading a cached policy envelope.
type Loaded struct {
	Policy PolicyDoc
	// Seq is the envelope seq to resume anti-replay from; 0 on fallback.
	Seq int64
	// Fallback is true when the cached policy was rejected and the embedded
	// shadow defaults are in force; Err says why.
	Fallback   bool
	Err        error
	Violations []policyguard.Violation
}

// LoadPolicy re-verifies a cached policy envelope at startup. Age is not
// checked (an offline agent keeps an old policy), but signature, tenant,
// kind and guardrails are. On any failure it falls back to the embedded
// shadow defaults, the same path as an invalid signature.
func LoadPolicy(raw []byte, t Trust) Loaded {
	fail := func(err error) Loaded {
		return Loaded{Policy: DefaultPolicyDoc(), Fallback: true, Err: err}
	}
	p, err := verifySigned(raw, t)
	if err != nil {
		return fail(err)
	}
	doc, err := decodePolicy(p)
	if err != nil {
		return fail(err)
	}
	if vs := Violations(doc); len(vs) != 0 {
		l := fail(ErrGuardrail)
		l.Violations = vs
		return l
	}
	return Loaded{Policy: doc, Seq: p.Seq}
}

// ErrNotPolicy means a verified envelope is not a policy or has no valid body.
var ErrNotPolicy = errors.New("policy: envelope is not a valid policy")

func decodePolicy(p EnvelopePayload) (PolicyDoc, error) {
	if p.Kind != KindPolicy {
		return PolicyDoc{}, ErrNotPolicy
	}
	var doc PolicyDoc
	if err := json.Unmarshal(p.Body, &doc); err != nil {
		return PolicyDoc{}, ErrNotPolicy
	}
	if _, err := doc.ToPolicy(); err != nil {
		return PolicyDoc{}, err
	}
	return doc, nil
}
