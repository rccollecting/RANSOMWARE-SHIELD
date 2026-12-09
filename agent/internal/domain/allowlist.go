package domain

import "strings"

// AllowEntry allows a process by SHA-256, or by verified signer plus path.
// A path alone is never accepted, and wildcards or empty fields never match:
// the agent enforces this even when the policy arrives signed.
type AllowEntry struct {
	SHA256 string
	Signer string
	Path   string
}

// Allowlist is the policy allowlist.
type Allowlist []AllowEntry

// Process is the enriched identity of a process. Signer is set only when the
// Authenticode signature was verified.
type Process struct {
	Path   string
	SHA256 string
	Signer string
	// Unhashed is set when the image was not hashed (for example over the size
	// cap). An empty SHA256 never matches a hash rule, and the intel feed can
	// count these images.
	Unhashed       bool
	UnhashedReason string
}

// Allows reports whether any entry permits p. A permitted process gets p = 0
// in the score.
func (l Allowlist) Allows(p Process) bool {
	for _, e := range l {
		if e.allows(p) {
			return true
		}
	}
	return false
}

func (e AllowEntry) allows(p Process) bool {
	if e.SHA256 != "" {
		return concrete(e.SHA256) && p.SHA256 != "" && strings.EqualFold(e.SHA256, p.SHA256)
	}
	if e.Signer == "" || e.Path == "" || !concrete(e.Signer) || !concrete(e.Path) {
		return false
	}
	return p.Signer != "" && p.Signer == e.Signer && normPath(p.Path) == normPath(e.Path)
}

func concrete(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.ContainsAny(s, "*?")
}

func normPath(p string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "/", `\`))
}
