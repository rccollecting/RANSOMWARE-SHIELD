package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"ransomware-shield/agent/internal/ports"
)

var (
	bucketAudit     = []byte("audit")
	bucketAuditMeta = []byte("audit_meta")
	keyAnchor       = []byte("anchor")
)

// ErrAuditTampered means the hash chain does not verify.
var ErrAuditTampered = errors.New("audit: hash chain broken")

// Audit is the local, append-only, hash-chained audit log. It deliberately
// has no delete or update method: the only way entries leave is rotation of
// the oldest ones, which keeps the chain head (anchor) so the rest still
// verifies. Each entry is also queued in the outbox for upload (subject
// "audit"), in the same transaction.
type Audit struct {
	mu    sync.Mutex
	s     *Store
	clock ports.Clock
	max   int
}

// Audit returns the log, keeping at most max entries (max <= 0 means 10000).
func (s *Store) Audit(clock ports.Clock, max int) *Audit {
	if max <= 0 {
		max = 10000
	}
	return &Audit{s: s, clock: clock, max: max}
}

// Append implements ports.AuditLog.
func (a *Audit) Append(kind string, detail map[string]string) (ports.AuditEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var e ports.AuditEntry
	err := a.s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketAudit)
		prev := string(tx.Bucket(bucketAuditMeta).Get(keyAnchor))
		if k, v := b.Cursor().Last(); k != nil {
			var last ports.AuditEntry
			if err := json.Unmarshal(v, &last); err != nil {
				return err
			}
			prev = last.Hash
		}
		seq, err := b.NextSequence()
		if err != nil {
			return err
		}
		e = ports.AuditEntry{
			Seq: seq, ID: newUUID(), At: a.clock.Now().UTC(), Kind: kind,
			Detail: detail, PrevHash: prev,
		}
		e.Hash = hashEntry(e)
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if err := b.Put(seqKey(seq), raw); err != nil {
			return err
		}
		if err := enqueue(tx, SubjectAudit, e.ID, raw); err != nil {
			return err
		}
		return rotate(tx, seq, a.max)
	})
	return e, err
}

// rotate drops entries older than the newest max, remembering the hash of the
// last one dropped as the new chain head.
func rotate(tx *bolt.Tx, last uint64, max int) error {
	if last <= uint64(max) {
		return nil
	}
	cutoff := last - uint64(max)
	b := tx.Bucket(bucketAudit)
	c := b.Cursor()
	for k, v := c.First(); k != nil; k, v = c.Next() {
		var e ports.AuditEntry
		if err := json.Unmarshal(v, &e); err != nil {
			return err
		}
		if e.Seq > cutoff {
			break
		}
		if err := tx.Bucket(bucketAuditMeta).Put(keyAnchor, []byte(e.Hash)); err != nil {
			return err
		}
		if err := c.Delete(); err != nil {
			return err
		}
	}
	return nil
}

// Entries returns the retained entries, oldest first.
func (a *Audit) Entries() ([]ports.AuditEntry, error) {
	var out []ports.AuditEntry
	err := a.s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketAudit).ForEach(func(_, v []byte) error {
			var e ports.AuditEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
			return nil
		})
	})
	return out, err
}

// Verify walks the chain from its anchor and fails on any edited, removed or
// reordered entry.
func (a *Audit) Verify() error {
	var anchor string
	_ = a.s.db.View(func(tx *bolt.Tx) error {
		anchor = string(tx.Bucket(bucketAuditMeta).Get(keyAnchor))
		return nil
	})
	es, err := a.Entries()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuditTampered, err)
	}
	prev := anchor
	for i, e := range es {
		if e.PrevHash != prev || e.Hash != hashEntry(e) || (i > 0 && e.Seq != es[i-1].Seq+1) {
			return fmt.Errorf("%w at seq %d", ErrAuditTampered, e.Seq)
		}
		prev = e.Hash
	}
	return nil
}

func hashEntry(e ports.AuditEntry) string {
	body, _ := json.Marshal(struct {
		Seq      uint64            `json:"seq"`
		ID       string            `json:"id"`
		At       time.Time         `json:"at"`
		Kind     string            `json:"kind"`
		Detail   map[string]string `json:"detail"`
		PrevHash string            `json:"prev_hash"`
	}{e.Seq, e.ID, e.At, e.Kind, e.Detail, e.PrevHash}) // map keys marshal sorted
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
