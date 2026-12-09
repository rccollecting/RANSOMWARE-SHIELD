package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"

	bolt "go.etcd.io/bbolt"

	"ransomware-shield/agent/internal/domain"
)

// Subjects an outbox entry can target.
const (
	SubjectEvent = "event"
	SubjectAudit = "audit"
)

// Entry is one queued message. ID is stable across restarts and is the dedup
// key the server side (Nats-Msg-Id) uses.
type Entry struct {
	Seq      uint64          `json:"seq"`
	ID       string          `json:"id"`
	Subject  string          `json:"subject"`
	Payload  json.RawMessage `json:"payload"`
	Attempts int             `json:"attempts"`
}

// Outbox is the durable queue behind ports.EventSink. Publish succeeds with
// no network; a sender drains Pending in order and calls MarkSent.
type Outbox struct{ s *Store }

// Outbox returns the queue.
func (s *Store) Outbox() *Outbox { return &Outbox{s: s} }

// Publish implements ports.EventSink. An empty event ID gets a fresh UUID; an
// ID already queued is not queued twice.
func (o *Outbox) Publish(_ context.Context, e domain.AgentEvent) error {
	if e.ID == "" {
		e.ID = newUUID()
	}
	payload, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("outbox: marshal event: %w", err)
	}
	return o.s.db.Update(func(tx *bolt.Tx) error {
		return enqueue(tx, SubjectEvent, e.ID, payload)
	})
}

// enqueue appends within tx, skipping an ID that is still pending.
func enqueue(tx *bolt.Tx, subject, id string, payload []byte) error {
	ids := tx.Bucket(bucketOutboxID)
	if ids.Get([]byte(id)) != nil {
		return nil
	}
	b := tx.Bucket(bucketOutbox)
	seq, err := b.NextSequence()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(Entry{Seq: seq, ID: id, Subject: subject, Payload: payload})
	if err != nil {
		return err
	}
	if err := b.Put(seqKey(seq), raw); err != nil {
		return err
	}
	return ids.Put([]byte(id), seqKey(seq))
}

// Pending returns up to limit unsent entries, oldest first.
func (o *Outbox) Pending(limit int) ([]Entry, error) {
	var out []Entry
	err := o.s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketOutbox).Cursor()
		for k, v := c.First(); k != nil && len(out) < limit; k, v = c.Next() {
			var e Entry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

// MarkSent removes a delivered entry.
func (o *Outbox) MarkSent(seq uint64) error {
	return o.s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketOutbox)
		v := b.Get(seqKey(seq))
		if v == nil {
			return nil
		}
		var e Entry
		if err := json.Unmarshal(v, &e); err != nil {
			return err
		}
		if err := tx.Bucket(bucketOutboxID).Delete([]byte(e.ID)); err != nil {
			return err
		}
		return b.Delete(seqKey(seq))
	})
}

// MarkFailed counts a failed delivery attempt; the entry stays queued.
func (o *Outbox) MarkFailed(seq uint64) error {
	return o.s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketOutbox)
		v := b.Get(seqKey(seq))
		if v == nil {
			return nil
		}
		var e Entry
		if err := json.Unmarshal(v, &e); err != nil {
			return err
		}
		e.Attempts++
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		return b.Put(seqKey(seq), raw)
	})
}

func seqKey(seq uint64) []byte {
	k := make([]byte, 8)
	binary.BigEndian.PutUint64(k, seq)
	return k
}
