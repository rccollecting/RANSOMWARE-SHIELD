// Package policyguard holds the guardrail limits compiled into the agent and
// the pure functions that check a policy against them. It is stdlib-only.
package policyguard

// These limits are INITIAL values (CISO decision) and are calibrated with
// shadow-mode data before Entrega 2. Changing them requires a new installer.
const (
	// MinHigh and MaxHigh bound the High threshold.
	MinHigh = 60
	MaxHigh = 85
	// MinCritical and MaxCritical bound the Critical threshold.
	MinCritical = 85
	MaxCritical = 98
	// MinThresholdGap is the minimum Critical minus High distance.
	MinThresholdGap = 10

	// MinHalfLifeSeconds and MaxHalfLifeSeconds bound the decay half-life H.
	MinHalfLifeSeconds = 15
	MaxHalfLifeSeconds = 300
	// MinWindowSeconds and MaxWindowSeconds bound the signal window W.
	MinWindowSeconds = 60
	MaxWindowSeconds = 900
)

// CanarySignal is the signal type exempt from the per-type cap rule: a canary
// touch is a direct Critical trigger and is not configurable by policy.
const CanarySignal = "canary_modified"

// CanaryTokens returns a copy of the location tokens a policy may use; see
// canaryTokens. The embedded list cannot be changed through the copy.
func CanaryTokens() []string { return append([]string(nil), canaryTokens...) }

// canaryTokens are the location tokens a policy may use for canary placement.
// The canary sensor resolves them to real paths on the host; any other token
// is rejected. A location is either a literal path or a token optionally
// followed by a subfolder, e.g. {USER_DOCUMENTS}\Work.
var canaryTokens = []string{
	"{USER_DOCUMENTS}",    // Documents of every local user profile
	"{USER_DESKTOP}",      // Desktop of every local user profile
	"{USER_PICTURES}",     // Pictures of every local user profile
	"{PUBLIC_DOCUMENTS}",  // C:\Users\Public\Documents
	"{FIXED_DRIVE_ROOTS}", // roots of non-system fixed drives
	"{SMB_SHARES}",        // paths of the shares this host serves
}

// Rule identifiers reported in Violation.Rule.
const (
	RuleCanaries          = "canaries"
	RuleCanaryToken       = "canary_token"
	RuleAllowlistAnchor   = "allowlist_anchor"
	RuleAllowlistWildcard = "allowlist_wildcard"
	RuleAllowlistPath     = "allowlist_path"
	RuleThresholds        = "thresholds"
	RuleTypeCap           = "type_cap"
	RuleDecay             = "decay"
)
