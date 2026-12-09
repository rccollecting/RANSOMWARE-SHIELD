// Package store is the agent's local persistence on bbolt: identity, state,
// the policy cache and the event outbox. It survives restarts and works
// without network.
package store

import (
	"crypto/rand"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketOutbox   = []byte("outbox")
	bucketOutboxID = []byte("outbox_ids")
	bucketPolicy   = []byte("policy")
	bucketState    = []byte("state")
	bucketIdentity = []byte("identity")
)

// Store owns the bbolt file.
type Store struct {
	db *bolt.DB
}

// Open opens or creates the database at path and its buckets.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketOutbox, bucketOutboxID, bucketPolicy, bucketState, bucketIdentity, bucketAudit, bucketAuditMeta} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: init buckets: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the file.
func (s *Store) Close() error { return s.db.Close() }

// PutIdentity stores an identity value (agent id, enrollment data).
func (s *Store) PutIdentity(key string, v []byte) error { return s.put(bucketIdentity, key, v) }

// Identity returns an identity value.
func (s *Store) Identity(key string) ([]byte, bool, error) { return s.get(bucketIdentity, key) }

// PutState stores a local state value (isolation state, C1 evidence).
func (s *Store) PutState(key string, v []byte) error { return s.put(bucketState, key, v) }

// State returns a local state value.
func (s *Store) State(key string) ([]byte, bool, error) { return s.get(bucketState, key) }

func (s *Store) put(bucket []byte, key string, v []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket).Put([]byte(key), v) })
}

func (s *Store) get(bucket []byte, key string) ([]byte, bool, error) {
	var out []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		if v := tx.Bucket(bucket).Get([]byte(key)); v != nil {
			out = append([]byte(nil), v...)
		}
		return nil
	})
	return out, out != nil, err
}

// newUUID returns a random UUIDv4.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
