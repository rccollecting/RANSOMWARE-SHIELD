//go:build windows

package dpapi

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	m := Machine{}
	secret := []byte("clave privada de prueba 0123456789")
	enc, err := m.Protect(secret)
	if err != nil {
		t.Fatalf("Protect: %v", err)
	}
	if bytes.Contains(enc, secret) {
		t.Fatal("el blob contiene el secreto en claro")
	}
	dec, err := m.Unprotect(enc)
	if err != nil {
		t.Fatalf("Unprotect: %v", err)
	}
	if !bytes.Equal(dec, secret) {
		t.Fatal("el secreto descifrado no coincide")
	}
}

func TestTamperedBlobFails(t *testing.T) {
	m := Machine{}
	enc, err := m.Protect([]byte("secreto"))
	if err != nil {
		t.Fatal(err)
	}
	enc[len(enc)-1] ^= 0xFF
	if _, err := m.Unprotect(enc); err == nil {
		t.Fatal("un blob alterado no debe descifrar")
	}
}

func TestOtherEntropyFails(t *testing.T) {
	enc, err := Machine{}.Protect([]byte("secreto"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (Machine{Entropy: []byte("otra")}).Unprotect(enc); err == nil {
		t.Fatal("con otra entropía no debe descifrar")
	}
}
