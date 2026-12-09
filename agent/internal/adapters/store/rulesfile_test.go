package store_test

import (
	"bytes"
	"testing"

	"ransomware-shield/agent/internal/adapters/store"
)

func TestRulesFileRoundTripAndOverwrite(t *testing.T) {
	rf := store.NewRulesFile(t.TempDir())
	got, err := rf.Load()
	if err != nil || got != nil {
		t.Fatalf("empty dir: got %q, %v; want nil, nil", got, err)
	}
	for _, want := range [][]byte{[]byte(`{"a":1}`), []byte(`{"b":2}`)} {
		if err := rf.Save(want); err != nil {
			t.Fatal(err)
		}
		got, err := rf.Load()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
}
