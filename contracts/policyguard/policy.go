package policyguard

// Policy carries only the fields the guard inspects. The agent maps its full
// policy onto it before calling Validate.
type Policy struct {
	Canaries   Canaries           `json:"canaries"`
	Allowlist  []AllowItem        `json:"allowlist"`
	Thresholds Thresholds         `json:"thresholds"`
	Caps       map[string]float64 `json:"caps"` // per signal type, 0..1
	Decay      Decay              `json:"decay"`
}

// Canaries is the decoy configuration.
type Canaries struct {
	Enabled   bool     `json:"enabled"`
	Locations []string `json:"locations"`
}

// AllowItem is one allowlist entry: a SHA-256, or a verified signer plus path.
// A path alone is never accepted.
type AllowItem struct {
	SHA256 string `json:"sha256,omitempty"`
	Signer string `json:"signer,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Thresholds are the High and Critical score levels.
type Thresholds struct {
	High     int `json:"high"`
	Critical int `json:"critical"`
}

// Decay holds the half-life H and window W, in seconds.
type Decay struct {
	HalfLifeSeconds int `json:"half_life_seconds"`
	WindowSeconds   int `json:"window_seconds"`
}

// Violation names the guardrail a policy broke.
type Violation struct {
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}
