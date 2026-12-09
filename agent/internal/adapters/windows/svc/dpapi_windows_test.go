//go:build windows

package svc_test

import (
	"bytes"
	"testing"

	"ransomware-shield/agent/internal/adapters/windows/svc"
)

// Machine scope DPAPI needs no elevation, so this runs in a normal session.
func TestDPAPIMachineRoundTrip(t *testing.T) {
	var s svc.DPAPISealer
	secret := []byte("p256-private-key-der-bytes-\x00\x01\x02")
	ent := []byte("install-id-1")
	blob, err := s.Seal(secret, ent)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Contains(blob, secret) || bytes.Contains(blob, []byte("p256-private")) {
		t.Fatal("sealed blob contains the plain text")
	}
	got, err := s.Open(blob, ent)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open = %q, %v; want the original", got, err)
	}
}

func TestDPAPIEntropyBindsTheBlob(t *testing.T) {
	var s svc.DPAPISealer
	blob, err := s.Seal([]byte("seed"), []byte("install-A"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Open(blob, []byte("install-B")); err == nil {
		t.Fatalf("opened with other entropy: %q", got)
	}
	if got, err := s.Open(blob, nil); err == nil {
		t.Fatalf("opened without entropy: %q", got)
	}
}

func TestDPAPIEmptyAndNoEntropy(t *testing.T) {
	var s svc.DPAPISealer
	blob, err := s.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Open(blob, nil); err != nil || string(got) != "x" {
		t.Fatalf("no-entropy round trip: %q %v", got, err)
	}
	if _, err := s.Seal(nil, nil); err == nil {
		t.Error("sealing nothing must be an error")
	}
}
