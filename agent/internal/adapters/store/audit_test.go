package store_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"ransomware-shield/agent/internal/adapters/store"
	"ransomware-shield/agent/internal/domain"
	"ransomware-shield/agent/internal/ports"
)

var _ ports.AuditLog = (*store.Audit)(nil)

func TestAuditChainSurvivesReopenAndDetectsTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	s, _ := store.Open(path)
	a := s.Audit(fixedClock{now}, 100)
	for _, k := range []string{"policy_rejected_guardrail", "breakglass_used", "agent_tamper"} {
		if _, err := a.Append(k, map[string]string{"rule": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Verify(); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	s2, _ := store.Open(path)
	a2 := s2.Audit(fixedClock{now}, 100)
	es, err := a2.Entries()
	if err != nil || len(es) != 3 || es[0].Kind != "policy_rejected_guardrail" {
		t.Fatalf("entries=%+v err=%v", es, err)
	}
	if es[1].PrevHash != es[0].Hash || es[0].PrevHash != "" {
		t.Fatal("chain not linked")
	}
	if _, err := a2.Append("later", nil); err != nil { // continues the chain after reopen
		t.Fatal(err)
	}
	if err := a2.Verify(); err != nil {
		t.Fatal(err)
	}
	_ = s2.Close()

	// Rewrite the middle entry behind the API's back.
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("audit"))
		c := b.Cursor()
		c.First()
		k, v := c.Next()
		var e map[string]any
		_ = json.Unmarshal(v, &e)
		e["kind"] = "nothing_to_see"
		raw, _ := json.Marshal(e)
		return b.Put(k, raw)
	})
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}
	s3 := open(t, path)
	if err := s3.Audit(fixedClock{now}, 100).Verify(); !errors.Is(err, store.ErrAuditTampered) {
		t.Fatalf("got %v want ErrAuditTampered", err)
	}
}

func TestAuditHasNoDeleteAPI(t *testing.T) {
	typ := reflect.TypeOf(&store.Audit{})
	for i := 0; i < typ.NumMethod(); i++ {
		switch typ.Method(i).Name {
		case "Append", "Entries", "Verify":
		default:
			t.Fatalf("unexpected method %s on audit log: it must be append-only", typ.Method(i).Name)
		}
	}
}

func TestAuditRotationKeepsChainHead(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "a.db"))
	a := s.Audit(fixedClock{now}, 5)
	for i := 0; i < 12; i++ {
		if _, err := a.Append("k", map[string]string{"i": string(rune('a' + i))}); err != nil {
			t.Fatal(err)
		}
	}
	es, _ := a.Entries()
	if len(es) != 5 || es[0].Seq != 8 || es[4].Seq != 12 {
		t.Fatalf("kept %d entries, first seq %d", len(es), es[0].Seq)
	}
	if err := a.Verify(); err != nil {
		t.Fatalf("chain breaks after rotation: %v", err)
	}
}

func TestAuditEntriesAreQueuedForUpload(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "a.db"))
	a := s.Audit(fixedClock{now}, 100)
	e1, _ := a.Append("breakglass_used", map[string]string{"isolation_id": "i1"})
	e2, _ := a.Append("agent_tamper", nil)
	p, _ := s.Outbox().Pending(10)
	if len(p) != 2 || p[0].Subject != store.SubjectAudit || p[0].ID != e1.ID || p[1].ID != e2.ID {
		t.Fatalf("pending=%+v", p)
	}
	if e1.ID == "" || e1.ID == e2.ID {
		t.Fatal("audit ids must be unique")
	}
}

func TestPolicyStoreAuditsGuardrailRejection(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	trust := domain.Trust{TenantID: "t1", AgentID: "a1", Keys: map[string]ed25519.PublicKey{"k1": pub}}
	s := open(t, filepath.Join(t.TempDir(), "a.db"))
	ps, _ := store.NewPolicyStore(s, trust, domain.DefaultPolicyDoc(), fixedClock{now})
	a := s.Audit(fixedClock{now}, 100)
	ps.SetAudit(a)

	bad := signed(t, priv, 3, func(d *domain.PolicyDoc) { d.Thresholds.High = 10 })
	if err := ps.Apply(bad); !errors.Is(err, domain.ErrGuardrail) {
		t.Fatal(err)
	}
	es, _ := a.Entries()
	if len(es) != 1 || es[0].Kind != "policy_rejected_guardrail" || es[0].Detail["rule"] == "" {
		t.Fatalf("entries=%+v", es)
	}
	// Reported through the outbox too.
	p, _ := s.Outbox().Pending(10)
	if len(p) != 1 || p[0].Subject != store.SubjectAudit {
		t.Fatalf("pending=%+v", p)
	}
	_ = time.Second
}
