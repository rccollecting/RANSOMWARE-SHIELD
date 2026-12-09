package app

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// Bounds on a rules bundle. A signed bundle is trusted, but the limits keep a
// bug or a compromised signer from turning the matcher into a DoS: matching
// cost is linear in tokens times rules, so the rule count and phrase sizes are
// capped. The matcher has no regular expressions (token and wildcard only),
// so there is no backtracking to bomb.
const (
	MaxCmdRules      = 512
	MaxCmdIDLen      = 64
	MaxCmdImages     = 16
	MaxCmdPhrases    = 32
	MaxCmdPatternLen = 256
	MaxRulesBytes    = 256 << 10
	// maxBundleBytes caps the whole envelope: base64 and JSON framing inflate
	// the rules document, so twice its cap leaves room and no more.
	maxBundleBytes = 2 * MaxRulesBytes
)

// ErrRulesTooLarge is returned for a bundle or rules document over its cap.
var ErrRulesTooLarge = errors.New("rules bundle: too large")

// RulesStore persists the last valid signed rules envelope in the agent data
// dir. Load returns nil, nil when nothing was stored.
type RulesStore interface {
	Load() ([]byte, error)
	Save(raw []byte) error
}

// RulesManager owns the active rule set. It accepts only rules envelopes
// signed by a pinned platform key, keeps the last valid set when a new bundle
// fails, and swaps the set atomically so sensors never see a partial update.
type RulesManager struct {
	store    RulesStore
	trust    domain.Trust
	now      func() time.Time
	degraded func(reason string)

	mu   sync.Mutex // serializes Apply and Subscribe; readers use cur only
	seq  int64
	subs []func(*CmdRuleSet)
	cur  atomic.Pointer[CmdRuleSet]
}

// NewRulesManager returns a manager that starts with an empty rule set.
// trust must hold the platform public keys. degraded is called with a reason
// when the agent has no valid rules (the caller emits sensor_degraded).
func NewRulesManager(store RulesStore, trust domain.Trust, now func() time.Time, degraded func(reason string)) *RulesManager {
	m := &RulesManager{store: store, trust: trust, now: now, degraded: degraded}
	m.cur.Store(&CmdRuleSet{})
	return m
}

// Start loads the stored bundle. A stored bundle is re-verified (signature,
// kind, tenant, target) but not for expiry: an offline agent keeps the last
// good rules. With nothing valid the agent runs with no rules and reports
// degraded, never silently.
func (m *RulesManager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, err := m.store.Load()
	if err != nil {
		m.degraded("rules store unreadable: " + err.Error())
		return fmt.Errorf("rules: load: %w", err)
	}
	if raw == nil {
		m.degraded("no rules bundle installed")
		return nil
	}
	rs, seq, err := m.decode(raw, func() (domain.EnvelopePayload, error) { return domain.VerifyStored(raw, m.trust) })
	if err != nil {
		m.degraded("stored rules bundle invalid: " + err.Error())
		return nil
	}
	m.seq = seq
	m.cur.Store(rs)
	return nil
}

// Apply verifies raw as a new rules bundle and, only if everything holds,
// persists it and swaps it in. Any failure leaves the active rules and the
// anti-replay counter untouched.
func (m *RulesManager) Apply(raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rs, seq, err := m.decode(raw, func() (domain.EnvelopePayload, error) {
		return domain.VerifyEnvelope(raw, m.trust, m.seq, m.now())
	})
	if err != nil {
		return err
	}
	if err := m.store.Save(raw); err != nil {
		return fmt.Errorf("rules: persist: %w", err)
	}
	m.seq = seq
	m.cur.Store(rs)
	for _, fn := range m.subs {
		fn(rs)
	}
	return nil
}

func (m *RulesManager) decode(raw []byte, verify func() (domain.EnvelopePayload, error)) (*CmdRuleSet, int64, error) {
	if len(raw) > maxBundleBytes {
		return nil, 0, ErrRulesTooLarge
	}
	p, err := verify()
	if err != nil {
		return nil, 0, err
	}
	if p.Kind != domain.KindRules {
		return nil, 0, fmt.Errorf("rules: %w: kind %q", domain.ErrUnknownKind, p.Kind)
	}
	if len(p.Body) > MaxRulesBytes {
		return nil, 0, ErrRulesTooLarge
	}
	rs, err := ParseCmdRules(p.Body)
	if err != nil {
		return nil, 0, err
	}
	return rs, p.Seq, nil
}

// Current returns the active rule set, never nil.
func (m *RulesManager) Current() *CmdRuleSet { return m.cur.Load() }

// Subscribe registers fn to receive every newly accepted rule set (for
// example proc.Sensor.SetRules). fn must not block or call back into m.
func (m *RulesManager) Subscribe(fn func(*CmdRuleSet)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.subs = append(m.subs, fn)
}
