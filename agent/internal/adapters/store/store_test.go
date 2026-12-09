package store_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/store"
	"ransomware-shield/agent/internal/domain"
	"ransomware-shield/agent/internal/ports"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

var (
	_ ports.EventSink   = (*store.Outbox)(nil)
	_ ports.PolicyStore = (*store.PolicyStore)(nil)
)

func open(t *testing.T, path string) *store.Store {
	t.Helper()
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestReopenKeepsIdentityStateAndQueue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutIdentity("agent_id", []byte("a1")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutState("isolation", []byte("smb_cut")); err != nil {
		t.Fatal(err)
	}
	ob := s.Outbox()
	for i := 0; i < 50; i++ {
		e := domain.AgentEvent{Type: domain.EventSignal, At: now.Add(time.Duration(i) * time.Second)}
		if err := ob.Publish(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	pend, err := ob.Pending(100)
	if err != nil || len(pend) != 50 {
		t.Fatalf("pending=%d err=%v", len(pend), err)
	}
	ids := make([]string, 0, len(pend))
	for _, p := range pend {
		ids = append(ids, p.ID)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2 := open(t, path)
	if v, ok, _ := s2.Identity("agent_id"); !ok || string(v) != "a1" {
		t.Fatalf("identity lost: %q %v", v, ok)
	}
	if v, ok, _ := s2.State("isolation"); !ok || string(v) != "smb_cut" {
		t.Fatalf("state lost: %q %v", v, ok)
	}
	pend2, err := s2.Outbox().Pending(100)
	if err != nil || len(pend2) != 50 {
		t.Fatalf("pending after reopen=%d err=%v", len(pend2), err)
	}
	seen := map[string]bool{}
	for i, p := range pend2 {
		if p.ID != ids[i] || p.ID == "" || seen[p.ID] {
			t.Fatalf("entry %d id %q, want stable unique %q", i, p.ID, ids[i])
		}
		seen[p.ID] = true
		if i > 0 && p.Seq <= pend2[i-1].Seq {
			t.Fatal("not in order")
		}
	}
}

func TestOutboxMarkSentRetryAndDedupe(t *testing.T) {
	s := open(t, filepath.Join(t.TempDir(), "a.db"))
	ob := s.Outbox()
	ctx := context.Background()
	for _, id := range []string{"e1", "e2", "e1"} { // e1 twice: dedupe
		if err := ob.Publish(ctx, domain.AgentEvent{ID: id, Type: domain.EventSignal, At: now}); err != nil {
			t.Fatal(err)
		}
	}
	p, _ := ob.Pending(10)
	if len(p) != 2 || p[0].ID != "e1" || p[1].ID != "e2" {
		t.Fatalf("pending=%+v", p)
	}
	if err := ob.MarkFailed(p[0].Seq); err != nil {
		t.Fatal(err)
	}
	p, _ = ob.Pending(10)
	if p[0].Attempts != 1 {
		t.Fatalf("attempts=%d", p[0].Attempts)
	}
	if err := ob.MarkSent(p[0].Seq); err != nil {
		t.Fatal(err)
	}
	p, _ = ob.Pending(10)
	if len(p) != 1 || p[0].ID != "e2" {
		t.Fatalf("after sent: %+v", p)
	}
	var ev domain.AgentEvent
	if err := json.Unmarshal(p[0].Payload, &ev); err != nil || ev.ID != "e2" {
		t.Fatalf("payload: %v %+v", err, ev)
	}
}

func signed(t *testing.T, priv ed25519.PrivateKey, seq int64, mutate func(*domain.PolicyDoc)) []byte {
	t.Helper()
	d := domain.DefaultPolicyDoc()
	d.Version = seq
	if mutate != nil {
		mutate(&d)
	}
	body, _ := json.Marshal(d)
	payload, _ := json.Marshal(domain.EnvelopePayload{
		Kind: domain.KindPolicy, TenantID: "t1", Target: "*", Seq: seq,
		IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), Body: body,
	})
	raw, _ := json.Marshal(domain.Envelope{
		Payload: payload,
		Sigs:    []domain.Signature{{Kid: "k1", Sig: ed25519.Sign(priv, payload)}},
	})
	return raw
}

func TestPolicyStorePersistsAndReverifiesOnLoad(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	trust := domain.Trust{TenantID: "t1", AgentID: "a1", Keys: map[string]ed25519.PublicKey{"k1": pub}}
	path := filepath.Join(t.TempDir(), "a.db")
	clk := fixedClock{now}

	s, _ := store.Open(path)
	ps, err := store.NewPolicyStore(s, trust, domain.DefaultPolicyDoc(), clk)
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.Apply(signed(t, priv, 7, nil)); err != nil {
		t.Fatal(err)
	}
	bad := signed(t, priv, 8, func(d *domain.PolicyDoc) { d.Thresholds.High = 10 })
	if err := ps.Apply(bad); !errors.Is(err, domain.ErrGuardrail) {
		t.Fatalf("got %v want ErrGuardrail", err)
	}
	if err := ps.Apply(signed(t, priv, 7, nil)); !errors.Is(err, domain.ErrReplay) {
		t.Fatalf("got %v want ErrReplay", err)
	}
	_ = s.Close()

	// Reopen much later: the envelope is long expired but still loads, and
	// replay protection survives the restart.
	s2 := open(t, path)
	ps2, err := store.NewPolicyStore(s2, trust, domain.DefaultPolicyDoc(), fixedClock{now.Add(30 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if ps2.Current().Version != 7 {
		t.Fatalf("version=%d want 7", ps2.Current().Version)
	}
	if err := ps2.Apply(signed(t, priv, 7, nil)); !errors.Is(err, domain.ErrReplay) {
		t.Fatalf("replay after restart: %v", err)
	}
	_ = s2.Close()

	// Different trust (rotated or forged keys): the cache is refused and the
	// initial policy stays.
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	other := domain.Trust{TenantID: "t1", AgentID: "a1", Keys: map[string]ed25519.PublicKey{"k1": pub2}}
	s3 := open(t, path)
	ps3, err := store.NewPolicyStore(s3, other, domain.DefaultPolicyDoc(), clk)
	if err != nil {
		t.Fatal(err)
	}
	if ps3.Current().Version != 0 {
		t.Fatalf("untrusted cache loaded: version=%d", ps3.Current().Version)
	}
}
