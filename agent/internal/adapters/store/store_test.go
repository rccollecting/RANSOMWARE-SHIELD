package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func ev(i int) shieldv1.AgentEvent {
	return shieldv1.AgentEvent{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Kind: shieldv1.EventSignal, TS: t0.Add(time.Duration(i) * time.Second),
		Signal: &shieldv1.Signal{ID: fmt.Sprint(i), Type: shieldv1.SigMassFileModification}}
}

func open(t *testing.T, path string, o Options) *DB {
	t.Helper()
	d, err := Open(path, o)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Reabrir el archivo conserva identidad, política y cola; 50 eventos salen
// en orden con UUID estable (tasks 1.8.1).
func TestReopenKeepsEverything(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	d := open(t, path, Options{})
	id := ports.Identity{AgentID: "a1", TenantID: "t1", AgentsURL: "https://agents.x", KeyBlob: []byte{1, 2, 3}}
	if err := d.SaveIdentity(id); err != nil {
		t.Fatal(err)
	}
	rec := ports.PolicyRecord{Envelope: shieldv1.SignedEnvelope{Payload: "cGF5bG9hZA=="}, Seq: 7, Version: 7, AppliedAt: t0}
	if err := d.SavePolicy(rec); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 50; i++ {
		if err := d.Enqueue(ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.PutState("k", 42); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	d = open(t, path, Options{})
	defer d.Close()
	gotID, ok, err := d.LoadIdentity()
	if err != nil || !ok || gotID.AgentID != "a1" || string(gotID.KeyBlob) != "\x01\x02\x03" {
		t.Fatalf("identidad: %+v %v %v", gotID, ok, err)
	}
	gotRec, ok, err := d.LoadPolicy()
	if err != nil || !ok || gotRec.Seq != 7 || gotRec.Envelope.Payload != rec.Envelope.Payload {
		t.Fatalf("política: %+v %v %v", gotRec, ok, err)
	}
	var v int
	if ok, _ := d.GetState("k", &v); !ok || v != 42 {
		t.Fatal("estado")
	}
	if n, _ := d.OutboxLen(); n != 50 {
		t.Fatalf("outbox %d", n)
	}
	items, err := d.PeekOutbox(500)
	if err != nil || len(items) != 50 {
		t.Fatalf("peek: %d %v", len(items), err)
	}
	for i, it := range items {
		if it.Event.ID != ev(i+1).ID {
			t.Fatalf("orden roto en %d: %s", i, it.Event.ID)
		}
		if i > 0 && it.Key <= items[i-1].Key {
			t.Fatal("claves no crecientes")
		}
	}
}

func TestPeekAckAndBatches(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "a.db"), Options{})
	defer d.Close()
	for i := 1; i <= 1200; i++ {
		if err := d.Enqueue(ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	var sizes []int
	next := 1
	for {
		items, err := d.PeekOutbox(500)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) == 0 {
			break
		}
		sizes = append(sizes, len(items))
		keys := make([]uint64, len(items))
		for i, it := range items {
			if it.Event.ID != ev(next).ID {
				t.Fatalf("esperaba %d, obtuve %s", next, it.Event.ID)
			}
			next++
			keys[i] = it.Key
		}
		// Peek no saca: sin ack se vuelve a ver lo mismo.
		again, _ := d.PeekOutbox(1)
		if again[0].Key != keys[0] {
			t.Fatal("peek no debe consumir")
		}
		if err := d.AckOutbox(keys); err != nil {
			t.Fatal(err)
		}
	}
	if fmt.Sprint(sizes) != "[500 500 200]" {
		t.Fatalf("lotes %v", sizes)
	}
	if n, _ := d.OutboxLen(); n != 0 {
		t.Fatalf("quedaron %d", n)
	}
}

func TestOutboxCapDropsOldest(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "a.db"), Options{MaxOutbox: 10})
	defer d.Close()
	for i := 1; i <= 15; i++ {
		if err := d.Enqueue(ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	items, _ := d.PeekOutbox(100)
	if len(items) != 10 || items[0].Event.ID != ev(6).ID {
		t.Fatalf("debían quedar los 10 más nuevos: %d, primero %s", len(items), items[0].Event.ID)
	}
	if n, _ := d.OutboxDropped(); n != 5 {
		t.Fatalf("descartados %d", n)
	}
}

func TestPublishIsEventSink(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "a.db"), Options{})
	defer d.Close()
	var sink ports.EventSink = d
	if err := sink.Publish(t.Context(), ev(1)); err != nil {
		t.Fatal(err)
	}
	if err := sink.Publish(t.Context(), shieldv1.AgentEvent{}); err == nil {
		t.Fatal("un evento sin id no se encola")
	}
	if n, _ := d.OutboxLen(); n != 1 {
		t.Fatal("no se encoló")
	}
}

func TestReadOnlyWhileLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	d := open(t, path, Options{})
	defer d.Close()
	_, err := Open(path, Options{ReadOnly: true, Timeout: 200 * time.Millisecond})
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("con el servicio abierto debía dar ErrLocked, dio %v", err)
	}
}

// ------------------------------------------------------------- auditoría

func TestAuditAppendOnlyChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	d := open(t, path, Options{})
	e := shieldv1.AuditEntry{Kind: shieldv1.AuditPolicyRejectedGuardrail, Message: "rechazada", Detail: map[string]string{"rule": "canaries"}}
	evt := shieldv1.AgentEvent{ID: "11111111-1111-4111-8111-111111111111", Kind: shieldv1.EventAudit, TS: t0, Audit: &e}
	r1, err := d.RecordAudit(t0, e, &evt)
	if err != nil {
		t.Fatal(err)
	}
	if r1.PrevHash != genesis || r1.Hash == "" {
		t.Fatalf("primera entrada %+v", r1)
	}
	r2, err := d.RecordAudit(t0.Add(time.Second), shieldv1.AuditEntry{Kind: shieldv1.AuditTamper, Message: "x"}, nil)
	if err != nil || r2.PrevHash != r1.Hash {
		t.Fatalf("encadenado: %+v %v", r2, err)
	}
	// El evento audit quedó en el outbox en la misma transacción.
	items, _ := d.PeekOutbox(10)
	if len(items) != 1 || items[0].Event.Audit == nil || items[0].Event.Audit.Kind != shieldv1.AuditPolicyRejectedGuardrail {
		t.Fatalf("outbox: %+v", items)
	}
	if err := d.VerifyAuditChain(); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()

	// Reabrir conserva.
	d = open(t, path, Options{})
	recs, _ := d.AuditRecords()
	if len(recs) != 2 || recs[0].Entry.Detail["rule"] != "canaries" {
		t.Fatalf("tras reabrir: %+v", recs)
	}
	if err := d.VerifyAuditChain(); err != nil {
		t.Fatal(err)
	}

	// Una alteración directa del archivo se detecta.
	err = d.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bAudit)
		var r ports.AuditRecord
		_ = json.Unmarshal(b.Get(u64key(1)), &r)
		r.Entry.Message = "aceptada"
		raw, _ := json.Marshal(r)
		return b.Put(u64key(1), raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.VerifyAuditChain(); !errors.Is(err, ErrAuditChain) {
		t.Fatalf("la alteración debía detectarse: %v", err)
	}
	_ = d.Close()
}

func TestAuditDeletionDetected(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "a.db"), Options{})
	defer d.Close()
	for i := 0; i < 5; i++ {
		if _, err := d.RecordAudit(t0, shieldv1.AuditEntry{Kind: shieldv1.AuditTamper, Message: fmt.Sprint(i)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	_ = d.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bAudit).Delete(u64key(3)) })
	if err := d.VerifyAuditChain(); !errors.Is(err, ErrAuditChain) {
		t.Fatalf("borrar una entrada debía detectarse: %v", err)
	}
}

func TestAuditRotationKeepsChain(t *testing.T) {
	d := open(t, filepath.Join(t.TempDir(), "a.db"), Options{MaxAudit: 5})
	defer d.Close()
	for i := 0; i < 12; i++ {
		if _, err := d.RecordAudit(t0.Add(time.Duration(i)*time.Second), shieldv1.AuditEntry{Kind: shieldv1.AuditTamper, Message: fmt.Sprint(i)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	recs, _ := d.AuditRecords()
	if len(recs) != 5 || recs[0].Seq != 8 || recs[4].Seq != 12 {
		t.Fatalf("rotación: %d entradas, primera %d", len(recs), recs[0].Seq)
	}
	if err := d.VerifyAuditChain(); err != nil {
		t.Fatalf("la cadena rotada debe verificar desde el ancla: %v", err)
	}
}
