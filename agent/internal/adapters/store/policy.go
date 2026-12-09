package store

import (
	"encoding/json"
	"fmt"
	"strconv"
	"sync"

	bolt "go.etcd.io/bbolt"

	"ransomware-shield/agent/internal/domain"
	"ransomware-shield/agent/internal/ports"
)

var (
	keyEnvelope = []byte("envelope")
	keySeq      = []byte("seq")
)

// PolicyStore keeps the policy in force and caches the signed envelope. The
// cache holds the envelope, never the decoded document, so every load runs
// signature and guardrails again (design 4.6): a tampered file is refused.
type PolicyStore struct {
	mu      sync.Mutex
	s       *Store
	trust   domain.Trust
	clock   ports.Clock
	current domain.PolicyDoc
	seq     int64
}

// NewPolicyStore loads the cached envelope, re-verified against trust. If
// there is none, or it no longer verifies, initial stays in force. The last
// accepted seq is kept apart so anti-replay survives a refused cache.
func NewPolicyStore(s *Store, trust domain.Trust, initial domain.PolicyDoc, clock ports.Clock) (*PolicyStore, error) {
	p := &PolicyStore{s: s, trust: trust, clock: clock, current: initial}
	var raw []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPolicy)
		if v := b.Get(keyEnvelope); v != nil {
			raw = append([]byte(nil), v...)
		}
		if v := b.Get(keySeq); v != nil {
			n, err := strconv.ParseInt(string(v), 10, 64)
			if err != nil {
				return fmt.Errorf("store: corrupt policy seq: %w", err)
			}
			p.seq = n
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if raw != nil {
		p.load(raw)
	}
	return p, nil
}

// load re-verifies a cached envelope as of its own issue time: it is expired
// by design after an offline stretch, and freshness is the receive path's
// concern, not the cache's.
func (p *PolicyStore) load(raw []byte) {
	var env domain.Envelope
	var pl domain.EnvelopePayload
	if json.Unmarshal(raw, &env) != nil || json.Unmarshal(env.Payload, &pl) != nil {
		return
	}
	res := domain.ApplyPolicy(raw, p.trust, pl.IssuedAt, p.current, 0)
	if !res.Accepted {
		return
	}
	p.current = res.Policy
	if res.Seq > p.seq {
		p.seq = res.Seq
	}
}

// Current implements ports.PolicyStore.
func (p *PolicyStore) Current() domain.PolicyDoc {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current
}

// Apply implements ports.PolicyStore: verify, validate, persist, swap. The
// swap happens only after the write commits.
func (p *PolicyStore) Apply(envelope []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	res := domain.ApplyPolicy(envelope, p.trust, p.clock.Now(), p.current, p.seq)
	if !res.Accepted {
		if len(res.Violations) > 0 {
			return fmt.Errorf("%w: %v", res.Err, res.Violations)
		}
		return res.Err
	}
	err := p.s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketPolicy)
		if err := b.Put(keyEnvelope, envelope); err != nil {
			return err
		}
		return b.Put(keySeq, []byte(strconv.FormatInt(res.Seq, 10)))
	})
	if err != nil {
		return fmt.Errorf("store: persist policy: %w", err)
	}
	p.current, p.seq = res.Policy, res.Seq
	return nil
}
