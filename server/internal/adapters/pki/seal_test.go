package pki

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func masterKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealKeyRoundTrip(t *testing.T) {
	t.Parallel()
	mk := masterKey(t)
	sealed, err := SealKey(mk, PurposeTenantSigning, "tenant-a", []byte("secret-key-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("secret-key-bytes")) {
		t.Fatal("ciphertext contains the plaintext")
	}
	got, err := OpenKey(mk, PurposeTenantSigning, "tenant-a", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "secret-key-bytes" {
		t.Fatalf("got %q", got)
	}
}

func TestOpenKeyRejectsSwapBetweenTenantsAndPurposes(t *testing.T) {
	t.Parallel()
	mk := masterKey(t)
	sealed, err := SealKey(mk, PurposeTenantSigning, "tenant-a", []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenKey(mk, PurposeTenantSigning, "tenant-b", sealed); err == nil {
		t.Error("ciphertext of tenant-a opened as tenant-b")
	}
	if _, err := OpenKey(mk, PurposeIssuingCA, "tenant-a", sealed); err == nil {
		t.Error("ciphertext opened under another purpose")
	}
	if _, err := OpenKey(masterKey(t), PurposeTenantSigning, "tenant-a", sealed); err == nil {
		t.Error("ciphertext opened with another master key")
	}
}

func TestSealKeyRejectsBadMasterKeyLength(t *testing.T) {
	t.Parallel()
	if _, err := SealKey([]byte("short"), PurposeIssuingCA, "", []byte("x")); err == nil {
		t.Fatal("expected error for a 5 byte master key")
	}
}
