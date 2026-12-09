package policyguard

import (
	"fmt"
	"sort"
	"strings"
)

// Validate checks p against the embedded limits. It is pure (no I/O) and
// reports every violated rule; an empty result means the policy is accepted.
func Validate(p Policy) []Violation {
	var vs []Violation
	vs = append(vs, checkCanaries(p.Canaries)...)
	vs = append(vs, checkAllowlist(p.Allowlist)...)
	vs = append(vs, checkThresholds(p.Thresholds)...)
	vs = append(vs, checkCaps(p.Caps, p.Thresholds.Critical)...)
	vs = append(vs, checkDecay(p.Decay)...)
	return vs
}

func checkCanaries(c Canaries) []Violation {
	if !c.Enabled {
		return []Violation{{RuleCanaries, "canaries must stay enabled"}}
	}
	var vs []Violation
	usable := false
	for i, loc := range c.Locations {
		if strings.TrimSpace(loc) == "" {
			continue
		}
		if !validLocation(loc) {
			vs = append(vs, Violation{RuleCanaryToken,
				fmt.Sprintf("canaries.locations[%d] has an unknown or misplaced token", i)})
			continue
		}
		usable = true
	}
	if !usable && len(vs) == 0 {
		vs = append(vs, Violation{RuleCanaries, "canaries need at least one location"})
	}
	return vs
}

// validLocation accepts a literal path, or a known token at the start
// optionally followed by a subfolder. Braces anywhere else, and parent
// traversal after a token, are rejected.
func validLocation(loc string) bool {
	loc = strings.TrimSpace(loc)
	if !strings.ContainsAny(loc, "{}") {
		return true
	}
	for _, tok := range CanaryTokens() {
		rest, ok := strings.CutPrefix(loc, tok)
		if !ok {
			continue
		}
		if strings.ContainsAny(rest, "{}") {
			return false
		}
		for _, part := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
			if part == ".." {
				return false
			}
		}
		return rest == "" || rest[0] == '\\' || rest[0] == '/'
	}
	return false
}

// forbiddenPathFragments are matched against the lowercased path with
// backslashes. A hit means the location is writable by a standard user.
var forbiddenPathFragments = []string{
	"%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%", "%homepath%",
	`\downloads\`, `\users\`, `\appdata\`, `\windows\temp\`,
}

func checkAllowlist(items []AllowItem) []Violation {
	var vs []Violation
	for i, it := range items {
		sha := strings.TrimSpace(it.SHA256)
		signer := strings.TrimSpace(it.Signer)
		path := strings.TrimSpace(it.Path)

		switch {
		case sha == "" && signer == "":
			vs = append(vs, Violation{RuleAllowlistAnchor,
				fmt.Sprintf("allowlist[%d] needs a SHA-256 or a verified signer", i)})
		case sha == "" && path == "":
			vs = append(vs, Violation{RuleAllowlistAnchor,
				fmt.Sprintf("allowlist[%d] signer needs a path", i)})
		}
		if it.SHA256 != "" && !isSHA256(sha) {
			vs = append(vs, Violation{RuleAllowlistWildcard,
				fmt.Sprintf("allowlist[%d] sha256 must be 64 hex characters", i)})
		}
		if it.Signer != "" && (signer == "" || strings.ContainsAny(signer, "*?")) {
			vs = append(vs, Violation{RuleAllowlistWildcard,
				fmt.Sprintf("allowlist[%d] signer must not be empty or a wildcard", i)})
		}
		if path != "" {
			norm := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
			// Anchor a leading separator so a bare "downloads\x" also matches.
			probe := `\` + strings.TrimPrefix(norm, `\`)
			for _, frag := range forbiddenPathFragments {
				if strings.Contains(norm, frag) || strings.Contains(probe, frag) {
					vs = append(vs, Violation{RuleAllowlistPath,
						fmt.Sprintf("allowlist[%d] path is in a user-writable location", i)})
					break
				}
			}
		}
	}
	return vs
}

func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

func checkThresholds(t Thresholds) []Violation {
	var vs []Violation
	if t.High < MinHigh || t.High > MaxHigh {
		vs = append(vs, Violation{RuleThresholds,
			fmt.Sprintf("high %d outside %d..%d", t.High, MinHigh, MaxHigh)})
	}
	if t.Critical < MinCritical || t.Critical > MaxCritical {
		vs = append(vs, Violation{RuleThresholds,
			fmt.Sprintf("critical %d outside %d..%d", t.Critical, MinCritical, MaxCritical)})
	}
	if t.Critical-t.High < MinThresholdGap {
		vs = append(vs, Violation{RuleThresholds,
			fmt.Sprintf("critical minus high must be at least %d", MinThresholdGap)})
	}
	return vs
}

// checkCaps enforces corroboration: no single signal type may reach Critical
// alone. The negated comparison also rejects NaN.
func checkCaps(caps map[string]float64, critical int) []Violation {
	names := make([]string, 0, len(caps))
	for name := range caps {
		if name != CanarySignal {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var vs []Violation
	for _, name := range names {
		c := caps[name]
		if !(c >= 0 && c*100 < float64(critical)) {
			vs = append(vs, Violation{RuleTypeCap,
				fmt.Sprintf("cap for %q must be >= 0 and below critical/100", name)})
		}
	}
	return vs
}

func checkDecay(d Decay) []Violation {
	var vs []Violation
	if d.HalfLifeSeconds < MinHalfLifeSeconds || d.HalfLifeSeconds > MaxHalfLifeSeconds {
		vs = append(vs, Violation{RuleDecay,
			fmt.Sprintf("half-life %ds outside %d..%d", d.HalfLifeSeconds, MinHalfLifeSeconds, MaxHalfLifeSeconds)})
	}
	if d.WindowSeconds < MinWindowSeconds || d.WindowSeconds > MaxWindowSeconds {
		vs = append(vs, Violation{RuleDecay,
			fmt.Sprintf("window %ds outside %d..%d", d.WindowSeconds, MinWindowSeconds, MaxWindowSeconds)})
	}
	return vs
}
