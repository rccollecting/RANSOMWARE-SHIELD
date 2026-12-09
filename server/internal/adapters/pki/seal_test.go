package pki

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"testing"

	"ransomware-shield/server/internal/keyring"
)

func rawKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func masterKey(t *testing.T) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(1, map[int][]byte{1: rawKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSealKeyIsVersioned(t *testing.T) {
	t.Parallel()
	sealed, err := SealKey(masterKey(t), PurposeTenantSigning, "tenant-a", []byte("k"))
	if err != nil || !bytes.HasPrefix(sealed, []byte("v1:")) {
		t.Fatalf("want a v1: value, got %q (%v)", sealed, err)
	}
}

func TestResealMigratesLegacyAndOldVersions(t *testing.T) {
	t.Parallel()
	oldKey, newKey := rawKey(t), rawKey(t)
	// Legacy format: nonce || GCM(aad), no version prefix.
	b, _ := aes.NewCipher(oldKey)
	gcm, _ := cipher.NewGCM(b)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	legacy := gcm.Seal(nonce, nonce, []byte("seed"), aad(PurposeTenantSigning, "t-1"))

	ring, _ := keyring.New(2, map[int][]byte{1: oldKey, 2: newKey})
	out, changed, err := Reseal(ring, PurposeTenantSigning, "t-1", legacy)
	if err != nil || !changed || !bytes.HasPrefix(out, []byte("v2:")) {
		t.Fatalf("Reseal legacy = %q, %v, %v", out, changed, err)
	}
	again, changed, err := Reseal(ring, PurposeTenantSigning, "t-1", out)
	if err != nil || changed || !bytes.Equal(again, out) {
		t.Fatalf("Reseal must be idempotent: changed=%v err=%v", changed, err)
	}
	newOnly, _ := keyring.New(2, map[int][]byte{2: newKey})
	if got, err := OpenKey(newOnly, PurposeTenantSigning, "t-1", out); err != nil || string(got) != "seed" {
		t.Fatalf("new key must open the resealed value: %q %v", got, err)
	}
	oldOnly, _ := keyring.New(1, map[int][]byte{1: oldKey})
	if _, err := OpenKey(oldOnly, PurposeTenantSigning, "t-1", out); err == nil {
		t.Fatal("old key must not open the resealed value")
	}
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
