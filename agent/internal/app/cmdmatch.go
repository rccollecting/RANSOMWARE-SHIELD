package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"ransomware-shield/agent/internal/domain"
)

// This file is a generic command-line matcher. It contains no attack strings:
// the detection rules are data (agent/rules/sabotage.json), loaded at runtime
// from the agent data dir and shipped signed with the policy bundle. A
// binary that carries attack command lines is flagged by antivirus, so the
// code only knows how to match tokens, phrases and image names.

// CmdRuleSetVersion is the only rules file format version understood.
const CmdRuleSetVersion = 1

// Rule scopes. A segment is one command of a chain (split on & | ; and
// newlines); the line scope sees the whole line, for script-style one-liners.
const (
	ScopeSegment = "segment"
	ScopeLine    = "line"
)

// CmdRule is one rule of the rules file.
//
//   - Images: token patterns naming the program (directory and ".exe" are
//     ignored). The rule applies to commands containing one of them.
//   - All: phrases that must all be present in the command.
//   - Any: when non-empty, at least one phrase must be present.
//
// A phrase is consecutive tokens separated by spaces; each token is
// alternatives separated by "|"; "*" at the start and/or end of an
// alternative is a wildcard. Matching is case-insensitive.
type CmdRule struct {
	ID     string            `json:"id"`
	Signal domain.SignalType `json:"signal"`
	Scope  string            `json:"scope,omitempty"`
	// Attribute says who the signal is attributed to: "self" (the process
	// running the command line, default) or "parent" (its creator), for small
	// tools that are only the instrument of the real actor.
	Attribute string   `json:"attribute,omitempty"`
	Images    []string `json:"images"`
	All       []string `json:"all,omitempty"`
	Any       []string `json:"any,omitempty"`

	images []pattern
	all    []phrase
	any    []phrase
}

type pattern struct {
	alts []altPattern
}

type altPattern struct {
	s          string
	prefixWild bool // leading *
	suffixWild bool // trailing *
}

type phrase []pattern

// Attribution targets of a rule.
const (
	AttributeSelf   = "self"
	AttributeParent = "parent"
)

// CmdFinding is one rule that matched a command line.
type CmdFinding struct {
	Type domain.SignalType
	// Rule is the id of the matching rule, for the audit trail.
	Rule string
	// Attribute is AttributeSelf or AttributeParent.
	Attribute string
}

// CmdRuleSet is an immutable, validated rule set, safe for concurrent use.
type CmdRuleSet struct {
	rules []CmdRule
}

type cmdRulesDoc struct {
	Version int       `json:"version"`
	Rules   []CmdRule `json:"rules"`
}

// ParseCmdRules validates and compiles a rules file. Unknown fields, unknown
// signal types, duplicate ids and rules that could match every command are
// errors, so a typo in a rules update cannot silently disable or flood detection.
func ParseCmdRules(data []byte) (*CmdRuleSet, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc cmdRulesDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("cmd rules: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("cmd rules: trailing data after the rule set")
	}
	if doc.Version != CmdRuleSetVersion {
		return nil, fmt.Errorf("cmd rules: version %d, want %d", doc.Version, CmdRuleSetVersion)
	}
	if err := checkBounds(doc.Rules); err != nil {
		return nil, err
	}
	known := domain.DefaultWeights()
	seen := map[string]bool{}
	for i := range doc.Rules {
		r := &doc.Rules[i]
		if strings.TrimSpace(r.ID) == "" || seen[r.ID] {
			return nil, fmt.Errorf("cmd rules: rule %d has an empty or duplicate id %q", i, r.ID)
		}
		seen[r.ID] = true
		if _, ok := known[r.Signal]; !ok {
			return nil, fmt.Errorf("cmd rules: %s: unknown signal %q", r.ID, r.Signal)
		}
		switch r.Scope {
		case "":
			r.Scope = ScopeSegment
		case ScopeSegment, ScopeLine:
		default:
			return nil, fmt.Errorf("cmd rules: %s: unknown scope %q", r.ID, r.Scope)
		}
		switch r.Attribute {
		case "":
			r.Attribute = AttributeSelf
		case AttributeSelf, AttributeParent:
		default:
			return nil, fmt.Errorf("cmd rules: %s: unknown attribute %q", r.ID, r.Attribute)
		}
		if len(r.Images) == 0 {
			return nil, fmt.Errorf("cmd rules: %s: no images", r.ID)
		}
		for _, img := range r.Images {
			p := compilePattern(img)
			if len(p.alts) == 0 || p.matchesAnything() {
				return nil, fmt.Errorf("cmd rules: %s: image %q would match any program", r.ID, img)
			}
			r.images = append(r.images, p)
		}
		var err error
		if r.all, err = compilePhrases(r.All); err != nil {
			return nil, fmt.Errorf("cmd rules: %s: all: %w", r.ID, err)
		}
		if r.any, err = compilePhrases(r.Any); err != nil {
			return nil, fmt.Errorf("cmd rules: %s: any: %w", r.ID, err)
		}
	}
	return &CmdRuleSet{rules: doc.Rules}, nil
}

// checkBounds enforces the size caps of a rules document before compiling.
func checkBounds(rules []CmdRule) error {
	if len(rules) > MaxCmdRules {
		return fmt.Errorf("cmd rules: %d rules, max %d", len(rules), MaxCmdRules)
	}
	for _, r := range rules {
		if len(r.ID) > MaxCmdIDLen || len(r.Images) > MaxCmdImages || len(r.All) > MaxCmdPhrases || len(r.Any) > MaxCmdPhrases {
			return fmt.Errorf("cmd rules: rule %q exceeds the size limits", r.ID)
		}
		for _, list := range [][]string{r.Images, r.All, r.Any} {
			for _, s := range list {
				if len(s) > MaxCmdPatternLen {
					return fmt.Errorf("cmd rules: rule %q has a pattern over %d bytes", r.ID, MaxCmdPatternLen)
				}
			}
		}
	}
	return nil
}

// SignalTypes lists the signal types the rule set can produce.
func (s *CmdRuleSet) SignalTypes() []domain.SignalType {
	var out []domain.SignalType
	seen := map[domain.SignalType]bool{}
	for _, r := range s.rules {
		if !seen[r.Signal] {
			seen[r.Signal] = true
			out = append(out, r.Signal)
		}
	}
	return out
}

func compilePattern(s string) pattern {
	var p pattern
	for _, a := range strings.Split(strings.ToLower(strings.TrimSpace(s)), "|") {
		if a == "" {
			continue
		}
		alt := altPattern{s: a}
		if strings.HasPrefix(alt.s, "*") {
			alt.prefixWild, alt.s = true, alt.s[1:]
		}
		if strings.HasSuffix(alt.s, "*") {
			alt.suffixWild, alt.s = true, alt.s[:len(alt.s)-1]
		}
		p.alts = append(p.alts, alt)
	}
	return p
}

func (p pattern) matchesAnything() bool {
	for _, a := range p.alts {
		if a.s == "" {
			return true
		}
	}
	return false
}

func (p pattern) match(tok string) bool {
	for _, a := range p.alts {
		switch {
		case a.prefixWild && a.suffixWild:
			if strings.Contains(tok, a.s) {
				return true
			}
		case a.prefixWild:
			if strings.HasSuffix(tok, a.s) {
				return true
			}
		case a.suffixWild:
			if strings.HasPrefix(tok, a.s) {
				return true
			}
		case tok == a.s:
			return true
		}
	}
	return false
}

func compilePhrases(in []string) ([]phrase, error) {
	var out []phrase
	for _, s := range in {
		fields := strings.Fields(s)
		if len(fields) == 0 {
			return nil, errors.New("empty phrase")
		}
		var ph phrase
		for _, f := range fields {
			p := compilePattern(f)
			if len(p.alts) == 0 {
				return nil, fmt.Errorf("empty token in %q", s)
			}
			ph = append(ph, p)
		}
		out = append(out, ph)
	}
	return out, nil
}

// has reports whether the phrase occurs as consecutive tokens.
func (ph phrase) has(toks []string) bool {
	for i := 0; i+len(ph) <= len(toks); i++ {
		ok := true
		for j, p := range ph {
			if !p.match(toks[i+j]) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// tokenize lowercases, drops cmd and PowerShell escape characters, turns
// quotes into spaces and splits the line into segments of tokens.
func tokenize(cmd string) [][]string {
	line := strings.NewReplacer("^", "", "`", "", `"`, " ", `'`, " ").Replace(strings.ToLower(cmd))
	var segs [][]string
	for _, seg := range strings.FieldsFunc(line, func(r rune) bool {
		return r == '&' || r == '|' || r == ';' || r == '\n' || r == '\r'
	}) {
		toks := strings.FieldsFunc(seg, func(r rune) bool {
			return r == ' ' || r == '\t' || r == ',' || r == '(' || r == ')' || r == '{' || r == '}' || r == '='
		})
		if len(toks) > 0 {
			segs = append(segs, toks)
		}
	}
	return segs
}

// imageBase strips the directory and a trailing ".exe" from a token.
func imageBase(tok string) string {
	if i := strings.LastIndexAny(tok, `\/`); i >= 0 {
		tok = tok[i+1:]
	}
	return strings.TrimSuffix(tok, ".exe")
}

// Match returns each rule matched by cmd once, in rule order.
func (s *CmdRuleSet) Match(cmd string) []CmdFinding {
	segs := tokenize(cmd)
	if len(segs) == 0 {
		return nil
	}
	var line []string
	for _, sg := range segs {
		line = append(line, sg...)
	}
	var out []CmdFinding
	for i := range s.rules {
		r := &s.rules[i]
		scopes := segs
		if r.Scope == ScopeLine {
			scopes = [][]string{line}
		}
		for _, toks := range scopes {
			if r.matches(toks) {
				out = append(out, CmdFinding{Type: r.Signal, Rule: r.ID, Attribute: r.Attribute})
				break
			}
		}
	}
	return out
}

func (r *CmdRule) matches(toks []string) bool {
	if !r.hasImage(toks) {
		return false
	}
	for _, ph := range r.all {
		if !ph.has(toks) {
			return false
		}
	}
	if len(r.any) == 0 {
		return true
	}
	for _, ph := range r.any {
		if ph.has(toks) {
			return true
		}
	}
	return false
}

func (r *CmdRule) hasImage(toks []string) bool {
	for _, t := range toks {
		b := imageBase(t)
		for _, p := range r.images {
			if p.match(b) {
				return true
			}
		}
	}
	return false
}
