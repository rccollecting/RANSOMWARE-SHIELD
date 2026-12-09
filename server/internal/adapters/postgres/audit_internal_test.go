package postgres

import (
	"bytes"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func baseEntry() Entry {
	return Entry{
		TenantID: "0b8f6f0e-1c2d-4e3f-8a9b-0123456789ab", ActorID: "11111111-1111-4111-8111-111111111111",
		Action: "policy.publish", Target: "policy/3", SourceIP: "203.0.113.7",
	}
}

func TestChainHashIsDeterministicAndBoundToPrev(t *testing.T) {
	prev := genesisHash()
	h1 := chainHash(prev, 1, t0, baseEntry(), `{"a":1}`)
	if h2 := chainHash(prev, 1, t0, baseEntry(), `{"a":1}`); !bytes.Equal(h1, h2) {
		t.Error("same input must give the same hash")
	}
	if len(h1) != 32 {
		t.Errorf("hash length = %d, want 32 (sha256)", len(h1))
	}
	other := append([]byte(nil), prev...)
	other[0] ^= 1
	if bytes.Equal(h1, chainHash(other, 1, t0, baseEntry(), `{"a":1}`)) {
		t.Error("a different prev_hash must change the hash")
	}
}

func TestChainHashChangesWithEveryField(t *testing.T) {
	prev := genesisHash()
	base := chainHash(prev, 1, t0, baseEntry(), `{}`)
	mut := map[string]func(*Entry){
		"tenant": func(e *Entry) { e.TenantID = "" },
		"actor":  func(e *Entry) { e.ActorID = "" },
		"second": func(e *Entry) { e.SecondActorID = "22222222-2222-4222-8222-222222222222" },
		"action": func(e *Entry) { e.Action = "policy.rollback" },
		"target": func(e *Entry) { e.Target = "policy/4" },
		"ip":     func(e *Entry) { e.SourceIP = "198.51.100.1" },
	}
	for name, f := range mut {
		e := baseEntry()
		f(&e)
		if bytes.Equal(base, chainHash(prev, 1, t0, e, `{}`)) {
			t.Errorf("changing %s did not change the hash", name)
		}
	}
	if bytes.Equal(base, chainHash(prev, 2, t0, baseEntry(), `{}`)) {
		t.Error("seq must be hashed")
	}
	if bytes.Equal(base, chainHash(prev, 1, t0.Add(time.Microsecond), baseEntry(), `{}`)) {
		t.Error("created_at must be hashed")
	}
	if bytes.Equal(base, chainHash(prev, 1, t0, baseEntry(), `{"x":1}`)) {
		t.Error("payload must be hashed")
	}
}

func TestChainHashFieldBoundariesAreUnambiguous(t *testing.T) {
	prev := genesisHash()
	a, b := baseEntry(), baseEntry()
	a.Action, a.Target = "ab", "c"
	b.Action, b.Target = "a", "bc"
	if bytes.Equal(chainHash(prev, 1, t0, a, `{}`), chainHash(prev, 1, t0, b, `{}`)) {
		t.Error(`("ab","c") and ("a","bc") must hash differently`)
	}
}

func TestCanonicalJSONIsKeyOrderAndSpacingIndependent(t *testing.T) {
	x, err := canonicalJSON([]byte(`{"b": 2, "a": {"d":1,"c":[1, 2]}}`))
	if err != nil {
		t.Fatal(err)
	}
	y, err := canonicalJSON([]byte(`{"a":{"c":[1,2],"d":1},"b":2}`))
	if err != nil {
		t.Fatal(err)
	}
	if x != y || x != `{"a":{"c":[1,2],"d":1},"b":2}` {
		t.Errorf("canonical forms differ: %q vs %q", x, y)
	}
	big, err := canonicalJSON([]byte(`{"n": 12345678901234567890}`))
	if err != nil || big != `{"n":12345678901234567890}` {
		t.Errorf("large number must survive: %q err=%v", big, err)
	}
	if _, err := canonicalJSON([]byte(`{`)); err == nil {
		t.Error("invalid json must fail")
	}
}
