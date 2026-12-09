// Package store es la persistencia local del agente sobre bbolt (design
// §4.1, ADR 13): outbox con orden estable, identidad, política cacheada,
// auditoría local append-only encadenada y estado chico (máximo de score de
// 24 h, último heartbeat, offset de reloj). Puro Go: corre en cualquier SO.
package store

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

var (
	bOutbox   = []byte("outbox")
	bIdentity = []byte("identity")
	bPolicy   = []byte("policy")
	bAudit    = []byte("audit")
	bState    = []byte("state")
	bMeta     = []byte("meta")

	kIdentity    = []byte("identity")
	kPolicy      = []byte("current")
	kOutboxCount = []byte("outbox_count")
	kOutboxDrop  = []byte("outbox_dropped")
	kAuditCount  = []byte("audit_count")
	kAuditAnchor = []byte("audit_anchor") // hash de la última entrada rotada
	kAuditHead   = []byte("audit_head")   // hash de la última entrada
)

// Límites por defecto.
const (
	DefaultMaxOutbox = 200_000
	DefaultMaxAudit  = 20_000
)

// Options configura el store.
type Options struct {
	MaxOutbox int // al pasarlo se descartan los eventos más viejos
	MaxAudit  int // al pasarlo se rotan las entradas más viejas, conservando la cadena
	ReadOnly  bool
	Timeout   time.Duration // espera del lock del archivo
}

// DB implementa ports.Store.
type DB struct {
	db        *bolt.DB
	maxOutbox int
	maxAudit  int
}

var _ ports.Store = (*DB)(nil)

// ErrLocked indica que otro proceso (el servicio) tiene el archivo abierto.
var ErrLocked = errors.New("la base local está en uso por otro proceso (¿el servicio ShieldAgent está corriendo?)")

// Open abre (o crea) la base en path.
func Open(path string, o Options) (*DB, error) {
	if o.MaxOutbox <= 0 {
		o.MaxOutbox = DefaultMaxOutbox
	}
	if o.MaxAudit <= 0 {
		o.MaxAudit = DefaultMaxAudit
	}
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Second
	}
	bdb, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: o.Timeout, ReadOnly: o.ReadOnly})
	if err != nil {
		if errors.Is(err, bolt.ErrTimeout) {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("abrir %s: %w", path, err)
	}
	d := &DB{db: bdb, maxOutbox: o.MaxOutbox, maxAudit: o.MaxAudit}
	if !o.ReadOnly {
		if err := bdb.Update(func(tx *bolt.Tx) error {
			for _, b := range [][]byte{bOutbox, bIdentity, bPolicy, bAudit, bState, bMeta} {
				if _, err := tx.CreateBucketIfNotExists(b); err != nil {
					return err
				}
			}
			// Recalcula el contador del outbox (autocorrección tras un corte).
			n := tx.Bucket(bOutbox).Stats().KeyN
			return putUint(tx.Bucket(bMeta), kOutboxCount, uint64(n))
		}); err != nil {
			_ = bdb.Close()
			return nil, err
		}
	}
	return d, nil
}

// Close cierra la base.
func (d *DB) Close() error { return d.db.Close() }

// ---------------------------------------------------------------- outbox

// Publish implementa ports.EventSink: encola el evento.
func (d *DB) Publish(_ context.Context, e shieldv1.AgentEvent) error { return d.Enqueue(e) }

// Enqueue encola eventos en orden. La clave es un secuencial de bbolt:
// el orden sobrevive reinicios.
func (d *DB) Enqueue(events ...shieldv1.AgentEvent) error {
	if len(events) == 0 {
		return nil
	}
	return d.db.Update(func(tx *bolt.Tx) error { return d.enqueueTx(tx, events...) })
}

func (d *DB) enqueueTx(tx *bolt.Tx, events ...shieldv1.AgentEvent) error {
	b := tx.Bucket(bOutbox)
	meta := tx.Bucket(bMeta)
	n := getUint(meta, kOutboxCount)
	for _, e := range events {
		if e.ID == "" {
			return errors.New("evento sin id")
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		seq, err := b.NextSequence()
		if err != nil {
			return err
		}
		if err := b.Put(u64key(seq), raw); err != nil {
			return err
		}
		n++
	}
	if over := int(n) - d.maxOutbox; over > 0 {
		// Sin red por mucho tiempo: se descartan los más viejos.
		victims := firstKeys(b, over)
		for _, k := range victims {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		dropped := len(victims)
		n -= uint64(dropped)
		if err := putUint(meta, kOutboxDrop, getUint(meta, kOutboxDrop)+uint64(dropped)); err != nil {
			return err
		}
	}
	return putUint(meta, kOutboxCount, n)
}

// PeekOutbox devuelve hasta max eventos desde el más viejo, sin sacarlos.
func (d *DB) PeekOutbox(max int) ([]ports.OutboxItem, error) {
	var out []ports.OutboxItem
	err := d.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bOutbox)
		if b == nil {
			return nil
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil && len(out) < max; k, v = c.Next() {
			var e shieldv1.AgentEvent
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("evento %d corrupto: %w", binary.BigEndian.Uint64(k), err)
			}
			out = append(out, ports.OutboxItem{Key: binary.BigEndian.Uint64(k), Event: e})
		}
		return nil
	})
	return out, err
}

// AckOutbox marca como enviados (borra) los eventos con esas claves.
func (d *DB) AckOutbox(keys []uint64) error {
	if len(keys) == 0 {
		return nil
	}
	return d.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bOutbox)
		meta := tx.Bucket(bMeta)
		n := getUint(meta, kOutboxCount)
		for _, k := range keys {
			kk := u64key(k)
			if b.Get(kk) == nil {
				continue
			}
			if err := b.Delete(kk); err != nil {
				return err
			}
			if n > 0 {
				n--
			}
		}
		return putUint(meta, kOutboxCount, n)
	})
}

// OutboxLen devuelve cuántos eventos esperan envío.
func (d *DB) OutboxLen() (int, error) {
	var n uint64
	err := d.db.View(func(tx *bolt.Tx) error {
		if m := tx.Bucket(bMeta); m != nil {
			n = getUint(m, kOutboxCount)
		}
		return nil
	})
	return int(n), err
}

// OutboxDropped devuelve cuántos eventos se descartaron por el tope.
func (d *DB) OutboxDropped() (uint64, error) {
	var n uint64
	err := d.db.View(func(tx *bolt.Tx) error {
		if m := tx.Bucket(bMeta); m != nil {
			n = getUint(m, kOutboxDrop)
		}
		return nil
	})
	return n, err
}

// -------------------------------------------------------------- identidad

// SaveIdentity guarda (o reemplaza, al renovar el certificado) la identidad.
func (d *DB) SaveIdentity(id ports.Identity) error {
	return d.putJSON(bIdentity, kIdentity, id)
}

// LoadIdentity devuelve la identidad guardada.
func (d *DB) LoadIdentity() (ports.Identity, bool, error) {
	var id ports.Identity
	ok, err := d.getJSON(bIdentity, kIdentity, &id)
	return id, ok, err
}

// ---------------------------------------------------------------- política

// SavePolicy guarda el sobre firmado aplicado con su seq y versión.
func (d *DB) SavePolicy(rec ports.PolicyRecord) error {
	return d.putJSON(bPolicy, kPolicy, rec)
}

// LoadPolicy devuelve la política cacheada (sin verificar: la verifica el
// dominio al cargar).
func (d *DB) LoadPolicy() (ports.PolicyRecord, bool, error) {
	var rec ports.PolicyRecord
	ok, err := d.getJSON(bPolicy, kPolicy, &rec)
	return rec, ok, err
}

// ------------------------------------------------------------------ estado

// PutState guarda un valor chico en JSON.
func (d *DB) PutState(key string, v any) error { return d.putJSON(bState, []byte(key), v) }

// GetState lee un valor guardado con PutState.
func (d *DB) GetState(key string, v any) (bool, error) { return d.getJSON(bState, []byte(key), v) }

func (d *DB) putJSON(bucket, key []byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return d.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucket).Put(key, raw) })
}

func (d *DB) getJSON(bucket, key []byte, v any) (bool, error) {
	var raw []byte
	err := d.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		if b == nil {
			return nil
		}
		if r := b.Get(key); r != nil {
			raw = append([]byte(nil), r...)
		}
		return nil
	})
	if err != nil || raw == nil {
		return false, err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return false, fmt.Errorf("%s/%s corrupto: %w", bucket, key, err)
	}
	return true, nil
}

// ------------------------------------------------------------------ helpers

// firstKeys copia las primeras n claves (borrar con el cursor mientras se
// itera puede saltear elementos en bbolt).
func firstKeys(b *bolt.Bucket, n int) [][]byte {
	var out [][]byte
	c := b.Cursor()
	for k, _ := c.First(); k != nil && len(out) < n; k, _ = c.Next() {
		out = append(out, append([]byte(nil), k...))
	}
	return out
}

func u64key(v uint64) []byte {
	var k [8]byte
	binary.BigEndian.PutUint64(k[:], v)
	return k[:]
}

func getUint(b *bolt.Bucket, k []byte) uint64 {
	if v := b.Get(k); len(v) == 8 {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}

func putUint(b *bolt.Bucket, k []byte, v uint64) error { return b.Put(k, u64key(v)) }
