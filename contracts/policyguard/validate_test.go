package policyguard_test

import (
	"slices"
	"testing"

	"ransomware-shield/contracts/policyguard"
)

const goodSHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// valid returns a policy that satisfies every guardrail.
func valid() policyguard.Policy {
	return policyguard.Policy{
		Canaries:   policyguard.Canaries{Enabled: true, Locations: []string{`C:\Users\*\Documents`}},
		Allowlist:  []policyguard.AllowItem{{SHA256: goodSHA}},
		Thresholds: policyguard.Thresholds{High: 70, Critical: 90},
		Caps: map[string]float64{
			"shadow_copy_delete_cmd": 0.80,
			"mass_file_modification": 0.75,
			"canary_modified":        1.0,
		},
		Decay: policyguard.Decay{HalfLifeSeconds: 60, WindowSeconds: 300},
	}
}

func rules(vs []policyguard.Violation) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.Rule)
	}
	slices.Sort(out)
	return out
}

func TestValidateAcceptsDefaults(t *testing.T) {
	t.Parallel()
	if vs := policyguard.Validate(valid()); len(vs) != 0 {
		t.Fatalf("expected no violations, got %+v", vs)
	}
}

func TestValidateRules(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(p *policyguard.Policy)
		want   string
	}{
		{"canaries disabled", func(p *policyguard.Policy) { p.Canaries.Enabled = false }, policyguard.RuleCanaries},
		{"canaries no locations", func(p *policyguard.Policy) { p.Canaries.Locations = nil }, policyguard.RuleCanaries},
		{"canaries blank locations", func(p *policyguard.Policy) { p.Canaries.Locations = []string{" ", ""} }, policyguard.RuleCanaries},
		{"allowlist temp", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Signer: "Acme", Path: `%TEMP%\x.exe`}}
		}, policyguard.RuleAllowlistPath},
		{"allowlist appdata", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{SHA256: goodSHA, Path: `%APPDATA%\x.exe`}}
		}, policyguard.RuleAllowlistPath},
		{"allowlist localappdata", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{SHA256: goodSHA, Path: `%LOCALAPPDATA%\x.exe`}}
		}, policyguard.RuleAllowlistPath},
		{"allowlist downloads", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{SHA256: goodSHA, Path: `D:\Data\Downloads\x.exe`}}
		}, policyguard.RuleAllowlistPath},
		{"allowlist profile", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Signer: "Acme", Path: `C:\Users\bob\tool.exe`}}
		}, policyguard.RuleAllowlistPath},
		{"allowlist userprofile var", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Signer: "Acme", Path: `%USERPROFILE%\tool.exe`}}
		}, policyguard.RuleAllowlistPath},
		{"allowlist forward slashes and case", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Signer: "Acme", Path: `c:/users/bob/AppData/Local/Temp/a.exe`}}
		}, policyguard.RuleAllowlistPath},
		{"allowlist path only", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Path: `C:\Program Files\Acme\a.exe`}}
		}, policyguard.RuleAllowlistAnchor},
		{"allowlist empty item", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{}}
		}, policyguard.RuleAllowlistAnchor},
		{"allowlist signer without path", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Signer: "Acme"}}
		}, policyguard.RuleAllowlistAnchor},
		{"allowlist wildcard signer", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Signer: "*", Path: `C:\Program Files\A\a.exe`}}
		}, policyguard.RuleAllowlistWildcard},
		{"allowlist partial wildcard signer", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Signer: "Acme*", Path: `C:\Program Files\A\a.exe`}}
		}, policyguard.RuleAllowlistWildcard},
		{"allowlist wildcard hash", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{SHA256: "*"}}
		}, policyguard.RuleAllowlistWildcard},
		{"allowlist malformed hash", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{SHA256: "abc"}}
		}, policyguard.RuleAllowlistWildcard},
		{"high too low", func(p *policyguard.Policy) { p.Thresholds.High = 59 }, policyguard.RuleThresholds},
		{"high too high", func(p *policyguard.Policy) { p.Thresholds.High = 86 }, policyguard.RuleThresholds},
		{"critical too low", func(p *policyguard.Policy) { p.Thresholds.Critical = 40 }, policyguard.RuleThresholds},
		{"critical too high", func(p *policyguard.Policy) { p.Thresholds.Critical = 99 }, policyguard.RuleThresholds},
		{"critical gap below 10", func(p *policyguard.Policy) {
			p.Thresholds = policyguard.Thresholds{High: 80, Critical: 89}
			p.Caps = map[string]float64{"x": 0.5}
		}, policyguard.RuleThresholds},
		{"cap reaches critical", func(p *policyguard.Policy) { p.Caps["mass_file_modification"] = 0.95 }, policyguard.RuleTypeCap},
		{"cap equals critical", func(p *policyguard.Policy) { p.Caps["mass_file_modification"] = 0.90 }, policyguard.RuleTypeCap},
		{"cap negative", func(p *policyguard.Policy) { p.Caps["mass_file_modification"] = -0.1 }, policyguard.RuleTypeCap},
		{"decay H too low", func(p *policyguard.Policy) { p.Decay.HalfLifeSeconds = 14 }, policyguard.RuleDecay},
		{"decay H too high", func(p *policyguard.Policy) { p.Decay.HalfLifeSeconds = 301 }, policyguard.RuleDecay},
		{"decay W too low", func(p *policyguard.Policy) { p.Decay.WindowSeconds = 59 }, policyguard.RuleDecay},
		{"decay W too high", func(p *policyguard.Policy) { p.Decay.WindowSeconds = 901 }, policyguard.RuleDecay},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := valid()
			tc.mutate(&p)
			got := rules(policyguard.Validate(p))
			if !slices.Contains(got, tc.want) {
				t.Fatalf("want rule %q among %v", tc.want, got)
			}
		})
	}
}

func TestValidateBoundariesAccepted(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(p *policyguard.Policy)
	}{
		{"high 60 critical 85 min gap", func(p *policyguard.Policy) {
			p.Thresholds = policyguard.Thresholds{High: 60, Critical: 85}
			p.Caps = map[string]float64{"a": 0.84}
		}},
		{"high 85 critical 95", func(p *policyguard.Policy) {
			p.Thresholds = policyguard.Thresholds{High: 85, Critical: 95}
			p.Caps = map[string]float64{"a": 0.94}
		}},
		{"critical 98", func(p *policyguard.Policy) {
			p.Thresholds = policyguard.Thresholds{High: 70, Critical: 98}
			p.Caps = map[string]float64{"a": 0.97}
		}},
		{"decay minimums", func(p *policyguard.Policy) { p.Decay = policyguard.Decay{HalfLifeSeconds: 15, WindowSeconds: 60} }},
		{"decay maximums", func(p *policyguard.Policy) { p.Decay = policyguard.Decay{HalfLifeSeconds: 300, WindowSeconds: 900} }},
		{"signer plus path", func(p *policyguard.Policy) {
			p.Allowlist = []policyguard.AllowItem{{Signer: "Acme Corp", Path: `C:\Program Files\Acme\a.exe`}}
		}},
		{"empty allowlist", func(p *policyguard.Policy) { p.Allowlist = nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := valid()
			tc.mutate(&p)
			if vs := policyguard.Validate(p); len(vs) != 0 {
				t.Fatalf("unexpected violations: %+v", vs)
			}
		})
	}
}

func TestViolationHasDetailAndMultipleReported(t *testing.T) {
	t.Parallel()
	p := valid()
	p.Canaries.Enabled = false
	p.Decay.WindowSeconds = 5
	vs := policyguard.Validate(p)
	if len(vs) < 2 {
		t.Fatalf("want at least 2 violations, got %+v", vs)
	}
	for _, v := range vs {
		if v.Rule == "" || v.Detail == "" {
			t.Fatalf("violation needs rule and detail: %+v", v)
		}
	}
}

func FuzzValidate(f *testing.F) {
	f.Add(true, "loc", goodSHA, "Acme", `C:\Program Files\A\a.exe`, 70, 90, 0.8, 60, 300)
	f.Add(false, "", "*", "", `%TEMP%\x`, 0, 100, 0.99, 0, 0)
	f.Fuzz(func(t *testing.T, enabled bool, loc, sha, signer, path string, high, crit int, capv float64, h, w int) {
		p := policyguard.Policy{
			Canaries:   policyguard.Canaries{Enabled: enabled, Locations: []string{loc}},
			Allowlist:  []policyguard.AllowItem{{SHA256: sha, Signer: signer, Path: path}},
			Thresholds: policyguard.Thresholds{High: high, Critical: crit},
			Caps:       map[string]float64{"t": capv, "canary_modified": 1},
			Decay:      policyguard.Decay{HalfLifeSeconds: h, WindowSeconds: w},
		}
		if len(policyguard.Validate(p)) != 0 {
			return
		}
		if !p.Canaries.Enabled || len(p.Canaries.Locations) == 0 {
			t.Fatal("accepted policy with canaries off")
		}
		if p.Thresholds.High < policyguard.MinHigh || p.Thresholds.High > policyguard.MaxHigh ||
			p.Thresholds.Critical < policyguard.MinCritical || p.Thresholds.Critical > policyguard.MaxCritical ||
			p.Thresholds.Critical-p.Thresholds.High < policyguard.MinThresholdGap {
			t.Fatalf("accepted bad thresholds %+v", p.Thresholds)
		}
		if !(capv >= 0 && capv*100 < float64(p.Thresholds.Critical)) {
			t.Fatalf("accepted bad cap %v", capv)
		}
		if h < policyguard.MinHalfLifeSeconds || h > policyguard.MaxHalfLifeSeconds ||
			w < policyguard.MinWindowSeconds || w > policyguard.MaxWindowSeconds {
			t.Fatalf("accepted bad decay %d %d", h, w)
		}
		it := p.Allowlist[0]
		if it.SHA256 == "" && it.Signer == "" {
			t.Fatal("accepted unanchored allowlist item")
		}
	})
}

// The token list lives in the binary: a caller cannot widen it by mutating
// what it got back.
func TestCanaryTokensReturnsACopy(t *testing.T) {
	t.Parallel()
	got := policyguard.CanaryTokens()
	if len(got) != 6 {
		t.Fatalf("want 6 tokens, got %v", got)
	}
	got[0] = "{EVERYTHING}"
	got = append(got, "{NOPE}")
	if again := policyguard.CanaryTokens(); len(again) != 6 || again[0] != "{USER_DOCUMENTS}" {
		t.Fatalf("mutating the result changed the embedded list: %v", again)
	}
	p := valid()
	p.Canaries.Locations = []string{"{EVERYTHING}"}
	if len(policyguard.Validate(p)) == 0 {
		t.Fatal("a token injected through the returned slice must stay rejected")
	}
}

func TestCanaryTokens(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		locs []string
		want bool // true when accepted
	}{
		{"every known token", []string{"{USER_DOCUMENTS}", "{USER_DESKTOP}", "{USER_PICTURES}", "{PUBLIC_DOCUMENTS}", "{FIXED_DRIVE_ROOTS}", "{SMB_SHARES}"}, true},
		{"token with subfolder", []string{`{USER_DOCUMENTS}\Work`}, true},
		{"literal path still fine", []string{`D:\Data`}, true},
		{"unknown token", []string{"{USER_HOME}"}, false},
		{"lowercase token", []string{"{user_documents}"}, false},
		{"token not at the start", []string{`C:\{USER_DOCUMENTS}`}, false},
		{"unbalanced brace", []string{"{USER_DOCUMENTS"}, false},
		{"known plus unknown", []string{"{USER_DOCUMENTS}", "{NOPE}"}, false},
		{"token then traversal", []string{`{USER_DOCUMENTS}\..\..`}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := valid()
			p.Canaries.Locations = tt.locs
			vs := policyguard.Validate(p)
			if tt.want && len(vs) != 0 {
				t.Fatalf("want accepted, got %+v", vs)
			}
			if !tt.want && !slices.Contains(rules(vs), policyguard.RuleCanaryToken) {
				t.Fatalf("want %s violation, got %+v", policyguard.RuleCanaryToken, vs)
			}
		})
	}
}
