package store

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Auditoría local append-only (tasks 1.8b): cada entrada guarda el hash de
// la anterior. No hay API de borrado ni de edición. Para acotar el tamaño,
// al pasar MaxAudit se rotan las más viejas y se guarda como "ancla" el hash
// de la última rotada: la cadena que queda sigue siendo verificable.

// genesis es el prev_hash de la primera entrada.
var genesis = hex.EncodeToString(make([]byte, sha256.Size))

// ErrAuditChain indica que la cadena de auditoría local fue alterada.
var ErrAuditChain = errors.New("la cadena de auditoría local no verifica (posible alteración)")

// hashedEntry es lo que se hashea: todo menos el propio hash.
type hashedEntry struct {
	Seq      uint64              `json:"seq"`
	TS       time.Time           `json:"ts"`
	Entry    shieldv1.AuditEntry `json:"entry"`
	PrevHash string              `json:"prev_hash"`
}

func auditHash(r ports.AuditRecord) (string, error) {
	raw, err := json.Marshal(hashedEntry{Seq: r.Seq, TS: r.TS.UTC(), Entry: r.Entry, PrevHash: r.PrevHash})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// RecordAudit agrega una entrada a la auditoría local y, si evt no es nil,
// la encola en el outbox en la misma transacción (se reporta al servidor
// con el mismo orden y dedupe que el resto de los eventos).
func (d *DB) RecordAudit(ts time.Time, e shieldv1.AuditEntry, evt *shieldv1.AgentEvent) (ports.AuditRecord, error) {
	var rec ports.AuditRecord
	err := d.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bAudit)
		meta := tx.Bucket(bMeta)
		seq, err := b.NextSequence()
		if err != nil {
			return err
		}
		prev := string(meta.Get(kAuditHead))
		if prev == "" {
			prev = genesis
		}
		rec = ports.AuditRecord{Seq: seq, TS: ts.UTC(), Entry: e, PrevHash: prev}
		if rec.Hash, err = auditHash(rec); err != nil {
			return err
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := b.Put(u64key(seq), raw); err != nil {
			return err
		}
		if err := meta.Put(kAuditHead, []byte(rec.Hash)); err != nil {
			return err
		}
		n := getUint(meta, kAuditCount) + 1
		if over := int(n) - d.maxAudit; over > 0 {
			if err := rotateAudit(b, meta, over); err != nil {
				return err
			}
			n -= uint64(over)
		}
		if err := putUint(meta, kAuditCount, n); err != nil {
			return err
		}
		if evt != nil {
			return d.enqueueTx(tx, *evt)
		}
		return nil
	})
	return rec, err
}

// rotateAudit saca las n entradas más viejas y deja como ancla el hash de la
// última sacada. Es interno: no hay forma de borrar entradas puntuales.
func rotateAudit(b, meta *bolt.Bucket, n int) error {
	keys := firstKeys(b, n)
	var anchor string
	for _, k := range keys {
		var r ports.AuditRecord
		if err := json.Unmarshal(b.Get(k), &r); err != nil {
			return err
		}
		anchor = r.Hash
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	if anchor == "" {
		return nil
	}
	return meta.Put(kAuditAnchor, []byte(anchor))
}

// AuditRecords devuelve las entradas vigentes en orden.
func (d *DB) AuditRecords() ([]ports.AuditRecord, error) {
	var out []ports.AuditRecord
	err := d.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bAudit)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, v []byte) error {
			var r ports.AuditRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			out = append(out, r)
			return nil
		})
	})
	return out, err
}

// VerifyAuditChain recorre la cadena desde el ancla (o el génesis) y
// devuelve ErrAuditChain si una entrada fue alterada, borrada o reordenada.
func (d *DB) VerifyAuditChain() error {
	return d.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bAudit)
		meta := tx.Bucket(bMeta)
		if b == nil || meta == nil {
			return nil
		}
		expected := string(meta.Get(kAuditAnchor))
		if expected == "" {
			expected = genesis
		}
		var lastSeq uint64
		first := true
		err := b.ForEach(func(k, v []byte) error {
			var r ports.AuditRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return fmt.Errorf("%w: entrada ilegible", ErrAuditChain)
			}
			if r.Seq != binary.BigEndian.Uint64(k) || (!first && r.Seq != lastSeq+1) {
				return fmt.Errorf("%w: seq %d fuera de orden", ErrAuditChain, r.Seq)
			}
			if r.PrevHash != expected {
				return fmt.Errorf("%w: prev_hash de la entrada %d no coincide", ErrAuditChain, r.Seq)
			}
			h, err := auditHash(r)
			if err != nil || h != r.Hash {
				return fmt.Errorf("%w: hash de la entrada %d no coincide", ErrAuditChain, r.Seq)
			}
			expected, lastSeq, first = r.Hash, r.Seq, false
			return nil
		})
		if err != nil {
			return err
		}
		if head := string(meta.Get(kAuditHead)); head != "" && head != expected {
			return fmt.Errorf("%w: la cabeza de la cadena no coincide con la última entrada", ErrAuditChain)
		}
		return nil
	})
}
