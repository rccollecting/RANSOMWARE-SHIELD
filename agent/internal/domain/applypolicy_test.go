package domain_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
	"ransomware-shield/contracts/policyguard"
)

func sealPolicy(t *testing.T, f fixture, seq int64, mutate func(*domain.PolicyDoc)) []byte {
	t.Helper()
	return seal(t, payload(seq, func(p *domain.EnvelopePayload) { p.Body = policyBody(t, mutate) }), f.signer)
}

func hasRule(vs []policyguard.Violation, rule string) bool {
	return slices.ContainsFunc(vs, func(v policyguard.Violation) bool { return v.Rule == rule })
}

const goodSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestApplyPolicyAcceptsCompliantSignedPolicy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cur := domain.DefaultPolicyDoc()
	raw := sealPolicy(t, f, 5, func(d *domain.PolicyDoc) {
		d.Allowlist = []domain.PolicyAllow{{SHA256: goodSHA}, {Signer: "ACME Corp", Path: `C:\Program Files\Acme\a.exe`}}
	})
	res := domain.ApplyPolicy(raw, f.trust, testNow, cur, 4)
	if !res.Accepted || res.Err != nil || len(res.Violations) != 0 {
		t.Fatalf("compliant policy rejected: %+v", res)
	}
	if res.Seq != 5 || res.Policy.Version != 7 || res.Policy.Mode != "enforce" || len(res.Policy.Allowlist) != 2 {
		t.Errorf("unexpected applied policy: %+v", res)
	}
}

// TestApplyPolicyRejectsEverySignedViolation is the success criterion: every
// validly signed envelope that breaks a limit is rejected whole.
func TestApplyPolicyRejectsEverySignedViolation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cur := domain.DefaultPolicyDoc()
	cases := []struct {
		name   string
		rule   string
		mutate func(*domain.PolicyDoc)
	}{
		{"canaries off", policyguard.RuleCanaries, func(d *domain.PolicyDoc) { d.Canaries = nil }},
		{"canary location blank", policyguard.RuleCanaries, func(d *domain.PolicyDoc) { d.Canaries = []string{"  "} }},
		{"allowlist path alone", policyguard.RuleAllowlistAnchor, func(d *domain.PolicyDoc) {
			d.Allowlist = []domain.PolicyAllow{{Path: `C:\tools\x.exe`}}
		}},
		{"allowlist empty entry", policyguard.RuleAllowlistAnchor, func(d *domain.PolicyDoc) {
			d.Allowlist = []domain.PolicyAllow{{}}
		}},
		{"allowlist signer without path", policyguard.RuleAllowlistAnchor, func(d *domain.PolicyDoc) {
			d.Allowlist = []domain.PolicyAllow{{Signer: "ACME"}}
		}},
		{"allowlist short sha", policyguard.RuleAllowlistWildcard, func(d *domain.PolicyDoc) {
			d.Allowlist = []domain.PolicyAllow{{SHA256: "abc"}}
		}},
		{"allowlist wildcard signer", policyguard.RuleAllowlistWildcard, func(d *domain.PolicyDoc) {
			d.Allowlist = []domain.PolicyAllow{{Signer: "*", Path: `C:\Program Files\a.exe`}}
		}},
		{"allowlist user-writable path", policyguard.RuleAllowlistPath, func(d *domain.PolicyDoc) {
			d.Allowlist = []domain.PolicyAllow{{Signer: "ACME", Path: `C:\Users\bob\Downloads\a.exe`}}
		}},
		{"high too low", policyguard.RuleThresholds, func(d *domain.PolicyDoc) { d.Thresholds.High = 50 }},
		{"critical too high", policyguard.RuleThresholds, func(d *domain.PolicyDoc) { d.Thresholds.Critical = 99 }},
		{"gap too small", policyguard.RuleThresholds, func(d *domain.PolicyDoc) {
			d.Thresholds.High, d.Thresholds.Critical = 85, 90
		}},
		{"single type reaches critical", policyguard.RuleTypeCap, func(d *domain.PolicyDoc) {
			d.Weights["shadow_copy_delete_cmd"] = 0.95
		}},
		{"negative cap", policyguard.RuleTypeCap, func(d *domain.PolicyDoc) { d.Weights["ransom_note_created"] = -0.1 }},
		{"half-life too short", policyguard.RuleDecay, func(d *domain.PolicyDoc) { d.Decay.HalfLifeSeconds = 5 }},
		{"window too long", policyguard.RuleDecay, func(d *domain.PolicyDoc) { d.Decay.WindowSeconds = 5000 }},
	}
	if len(cases) < 12 {
		t.Fatalf("corpus has %d cases, want at least 12", len(cases))
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := domain.ApplyPolicy(sealPolicy(t, f, 5, tc.mutate), f.trust, testNow, cur, 4)
			if res.Accepted {
				t.Fatalf("violating policy was applied: %+v", res.Policy)
			}
			if !errors.Is(res.Err, domain.ErrGuardrail) {
				t.Errorf("err = %v, want ErrGuardrail", res.Err)
			}
			if !hasRule(res.Violations, tc.rule) {
				t.Errorf("violations %v do not include rule %q", res.Violations, tc.rule)
			}
			if res.Policy.Version != cur.Version || res.Policy.Mode != cur.Mode || res.Seq != 4 {
				t.Errorf("rejection must keep the current policy and seq: %+v", res)
			}
		})
	}
}

func TestApplyPolicyRejectsOlderVersionByReplay(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cur := domain.DefaultPolicyDoc()
	cur.Version = 12
	// v10 is correctly signed and compliant, but seq 10 follows applied seq 12.
	older := seal(t, payload(10, func(p *domain.EnvelopePayload) {
		p.Body = policyBody(t, func(d *domain.PolicyDoc) { d.Version = 10 })
	}), f.signer)
	res := domain.ApplyPolicy(older, f.trust, testNow, cur, 12)
	if res.Accepted || !errors.Is(res.Err, domain.ErrReplay) {
		t.Fatalf("older seq must be rejected as replay: %+v", res)
	}
	if res.Policy.Version != 12 || res.Seq != 12 {
		t.Errorf("current policy must stay in force: %+v", res)
	}
	// A newer seq is accepted: the rejection above came from seq, not elsewhere.
	newer := sealPolicy(t, f, 13, func(d *domain.PolicyDoc) { d.Version = 13 })
	if got := domain.ApplyPolicy(newer, f.trust, testNow, cur, 12); !got.Accepted || got.Policy.Version != 13 {
		t.Fatalf("newer policy rejected: %+v", got)
	}
}

func TestApplyPolicyRejectsNonPolicyKindAndBadBody(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cur := domain.DefaultPolicyDoc()
	command := seal(t, payload(5, func(p *domain.EnvelopePayload) {
		p.Kind = domain.KindCommand
		p.Body = policyBody(t, nil)
	}), f.signer)
	badMode := sealPolicy(t, f, 5, func(d *domain.PolicyDoc) { d.Mode = "yolo" })
	for name, raw := range map[string][]byte{"command kind": command, "unknown mode": badMode} {
		res := domain.ApplyPolicy(raw, f.trust, testNow, cur, 4)
		if res.Accepted || res.Err == nil {
			t.Errorf("%s was applied: %+v", name, res)
		}
	}
}

func TestApplyPolicyPropagatesEnvelopeErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, other := newKey(t)
	forged := seal(t, payload(5, func(p *domain.EnvelopePayload) { p.Body = policyBody(t, nil) }),
		signer{kid: testKid, key: other})
	res := domain.ApplyPolicy(forged, f.trust, testNow, domain.DefaultPolicyDoc(), 4)
	if res.Accepted || !errors.Is(res.Err, domain.ErrBadSignature) {
		t.Fatalf("forged envelope: %+v", res)
	}
}

func TestLoadCachedPolicyThatBreaksGuardrailsFallsBackToShadowDefaults(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	raw := sealPolicy(t, f, 9, func(d *domain.PolicyDoc) { d.Thresholds.High = 10 })
	got := domain.LoadPolicy(raw, f.trust)
	if !got.Fallback || !errors.Is(got.Err, domain.ErrGuardrail) {
		t.Fatalf("expected guardrail fallback: %+v", got)
	}
	if !hasRule(got.Violations, policyguard.RuleThresholds) {
		t.Errorf("violations = %v, want thresholds", got.Violations)
	}
	if got.Policy.Mode != "shadow" || got.Policy.Response.AutoEnabled || got.Seq != 0 {
		t.Errorf("fallback must be shadow defaults: %+v", got)
	}
}

func TestDefaultPolicyPassesGuardrails(t *testing.T) {
	t.Parallel()
	if vs := domain.Violations(domain.DefaultPolicyDoc()); len(vs) != 0 {
		t.Fatalf("embedded defaults violate the limits: %v", vs)
	}
	bad := domain.DefaultPolicyDoc()
	bad.Thresholds.High = 1
	if vs := domain.Violations(bad); !hasRule(vs, policyguard.RuleThresholds) {
		t.Fatalf("Violations did not flag a bad threshold: %v", vs)
	}
}

// TestPolicyCannotChangeTheLimits sends a signed policy that tries to carry
// its own limits. The limits live in the binary, so it is still rejected.
func TestPolicyCannotChangeTheLimits(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	body := policyBody(t, func(d *domain.PolicyDoc) { d.Thresholds.High = 10 })
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	m["limits"] = map[string]any{"min_high": 0, "max_high": 100}
	m["min_high"] = 0
	m["MinHigh"] = 0
	forged, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	raw := seal(t, payload(5, func(p *domain.EnvelopePayload) { p.Body = forged }), f.signer)
	res := domain.ApplyPolicy(raw, f.trust, time.Time(testNow), domain.DefaultPolicyDoc(), 4)
	if res.Accepted || !hasRule(res.Violations, policyguard.RuleThresholds) {
		t.Fatalf("policy-carried limits must be ignored: %+v", res)
	}
}
