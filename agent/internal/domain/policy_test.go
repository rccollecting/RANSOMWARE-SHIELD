package domain_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

func policyBody(t *testing.T, mutate func(*domain.PolicyDoc)) json.RawMessage {
	t.Helper()
	d := domain.DefaultPolicyDoc()
	d.Version = 7
	d.Mode = "enforce"
	d.Response.AutoEnabled = true
	if mutate != nil {
		mutate(&d)
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDefaultPolicyDocIsShadowWithAutoOff(t *testing.T) {
	t.Parallel()
	d := domain.DefaultPolicyDoc()
	if d.Mode != "shadow" || d.Response.AutoEnabled {
		t.Errorf("defaults must be shadow with auto off: %+v", d)
	}
	if d.Thresholds.High != 70 || d.Thresholds.Critical != 90 {
		t.Errorf("default thresholds = %d/%d, want 70/90", d.Thresholds.High, d.Thresholds.Critical)
	}
	if d.Decay.HalfLifeSeconds != 60 || d.Decay.WindowSeconds != 300 {
		t.Errorf("default decay = %+v, want 60/300", d.Decay)
	}
	if len(d.Canaries) == 0 {
		t.Error("default policy needs at least one canary location")
	}
}

func TestDefaultCanaryLocationsAreTheTokenSet(t *testing.T) {
	t.Parallel()
	want := []string{
		"{USER_DOCUMENTS}", "{USER_DESKTOP}", "{USER_PICTURES}",
		"{PUBLIC_DOCUMENTS}", "{FIXED_DRIVE_ROOTS}", "{SMB_SHARES}",
	}
	got := domain.DefaultPolicyDoc().Canaries
	if !slices.Equal(got, want) {
		t.Errorf("canaries = %v, want %v", got, want)
	}
	if vs := domain.Violations(domain.DefaultPolicyDoc()); len(vs) != 0 {
		t.Errorf("default policy violates its own guardrails: %+v", vs)
	}
}

func TestDefaultPolicyDocMatchesEngineDefaults(t *testing.T) {
	t.Parallel()
	got := domain.DefaultPolicyDoc().Config()
	want := domain.DefaultConfig()
	if got.High != want.High || got.Critical != want.Critical ||
		got.Window != want.Window || got.HalfLife != want.HalfLife {
		t.Errorf("config %+v differs from engine defaults %+v", got, want)
	}
	if got.Weights[domain.ShadowCopyDeleteCmd].Cap != want.Weights[domain.ShadowCopyDeleteCmd].Cap {
		t.Errorf("cap for shadow_copy_delete_cmd = %v, want %v",
			got.Weights[domain.ShadowCopyDeleteCmd].Cap, want.Weights[domain.ShadowCopyDeleteCmd].Cap)
	}
}

func TestPolicyDocToPolicyAndConfig(t *testing.T) {
	t.Parallel()
	d := domain.DefaultPolicyDoc()
	d.Mode = "enforce"
	d.Response.AutoEnabled = true
	d.Thresholds.High = 75
	d.Thresholds.Critical = 92
	d.Decay.HalfLifeSeconds = 30
	d.Decay.WindowSeconds = 120
	d.Weights["shadow_copy_delete_cmd"] = 0.5
	d.Allowlist = []domain.PolicyAllow{{SHA256: "ab"}, {Signer: "ACME", Path: `C:\acme\a.exe`}}

	p, err := d.ToPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != domain.ModeEnforce || !p.AutoEnabled || len(p.Allowlist) != 2 {
		t.Errorf("unexpected policy: %+v", p)
	}
	if p.Allowlist[1].Signer != "ACME" || p.Allowlist[1].Path != `C:\acme\a.exe` {
		t.Errorf("allowlist not mapped: %+v", p.Allowlist)
	}
	cfg := d.Config()
	if cfg.High != 75 || cfg.Critical != 92 || cfg.HalfLife != 30*time.Second || cfg.Window != 120*time.Second {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if cfg.Weights[domain.ShadowCopyDeleteCmd].Cap != 0.5 {
		t.Errorf("cap = %v, want 0.5", cfg.Weights[domain.ShadowCopyDeleteCmd].Cap)
	}
}

func TestPolicyDocRejectsUnknownMode(t *testing.T) {
	t.Parallel()
	d := domain.DefaultPolicyDoc()
	d.Mode = "yolo"
	if _, err := d.ToPolicy(); !errors.Is(err, domain.ErrPolicyMode) {
		t.Fatalf("got %v, want ErrPolicyMode", err)
	}
}

func TestLoadCachedPolicyUsesVerifiedPolicy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	// A cached envelope is old: it must not be rejected for being expired.
	raw := seal(t, payload(9, func(p *domain.EnvelopePayload) {
		p.Body = policyBody(t, nil)
		p.ExpiresAt = testNow.Add(-48 * time.Hour)
	}), f.signer)
	got := domain.LoadPolicy(raw, f.trust)
	if got.Fallback || got.Err != nil {
		t.Fatalf("valid cached policy not loaded: %+v", got)
	}
	if got.Seq != 9 || got.Policy.Version != 7 || got.Policy.Mode != "enforce" {
		t.Errorf("unexpected loaded policy: %+v", got)
	}
}

func TestLoadCachedPolicyThatFailsVerificationFallsBackToShadowDefaults(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, otherKey := newKey(t)
	cases := map[string][]byte{
		"bad signature": seal(t, payload(9, func(p *domain.EnvelopePayload) { p.Body = policyBody(t, nil) }),
			signer{kid: testKid, key: otherKey}),
		"no signatures": seal(t, payload(9, func(p *domain.EnvelopePayload) { p.Body = policyBody(t, nil) })),
		"corrupt":       []byte("garbage"),
		"wrong kind": seal(t, payload(9, func(p *domain.EnvelopePayload) {
			p.Kind = domain.KindCommand
			p.Body = policyBody(t, nil)
		}), f.signer),
		"unparsable body": seal(t, payload(9, func(p *domain.EnvelopePayload) { p.Body = json.RawMessage(`"x"`) }), f.signer),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := domain.LoadPolicy(raw, f.trust)
			if !got.Fallback || got.Err == nil {
				t.Fatalf("expected fallback with a reason: %+v", got)
			}
			if got.Policy.Mode != "shadow" || got.Policy.Response.AutoEnabled || got.Seq != 0 {
				t.Errorf("fallback must be shadow defaults at seq 0: %+v", got)
			}
		})
	}
}
