package keyring_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"ransomware-shield/server/internal/keyring"
)

func key(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

// legacySeal reproduces the pre-versioning format: nonce || AES-GCM(aad).
func legacySeal(t *testing.T, key, aad, pt []byte) []byte {
	t.Helper()
	b, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(b)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return gcm.Seal(nonce, nonce, pt, aad)
}

func TestSealCarriesVersionAndRoundTrips(t *testing.T) {
	t.Parallel()
	r, err := keyring.New(2, map[int][]byte{2: key(t)})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := r.Seal([]byte("ctx"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sealed, []byte("v2:")) {
		t.Fatalf("missing version prefix: %q", sealed[:4])
	}
	if v, ok := keyring.VersionOf(sealed); !ok || v != 2 {
		t.Fatalf("VersionOf = %d, %v", v, ok)
	}
	got, ver, err := r.Open([]byte("ctx"), nil, sealed)
	if err != nil || string(got) != "secret" || ver != 2 {
		t.Fatalf("Open = %q, %d, %v", got, ver, err)
	}
	if _, _, err := r.Open([]byte("other"), nil, sealed); err == nil {
		t.Error("a different context must not open the value")
	}
}

func TestVersionIsBoundInAAD(t *testing.T) {
	t.Parallel()
	shared := key(t)
	r, _ := keyring.New(2, map[int][]byte{1: shared, 2: shared})
	sealed, _ := r.Seal([]byte("ctx"), []byte("secret"))
	relabeled := append([]byte("v1:"), sealed[3:]...)
	if _, _, err := r.Open([]byte("ctx"), nil, relabeled); err == nil {
		t.Fatal("a value relabeled to another version must not open, even with the same key bytes")
	}
}

func TestOpenLegacyAndOldKeys(t *testing.T) {
	t.Parallel()
	oldKey, newKey := key(t), key(t)
	legacy := legacySeal(t, oldKey, []byte("aad"), []byte("pt"))
	r, _ := keyring.New(2, map[int][]byte{1: oldKey, 2: newKey})
	got, ver, err := r.Open([]byte("ctx"), []byte("aad"), legacy)
	if err != nil || string(got) != "pt" || ver != 0 {
		t.Fatalf("legacy Open = %q, %d, %v", got, ver, err)
	}
	only, _ := keyring.New(2, map[int][]byte{2: newKey})
	if _, _, err := only.Open([]byte("ctx"), []byte("aad"), legacy); err == nil {
		t.Error("without the old key a legacy value must not open")
	}
}

func TestParseKey(t *testing.T) {
	t.Parallel()
	raw := key(t)
	b64 := base64.StdEncoding.EncodeToString(raw)
	for in, want := range map[string]int{b64 + "\n": 1, "v3:" + b64: 3} {
		v, k, err := keyring.ParseKey(in)
		if err != nil || v != want || !bytes.Equal(k, raw) {
			t.Errorf("ParseKey(%.6q) = %d, %v", in, v, err)
		}
	}
	for _, bad := range []string{"", "v0:" + b64, "vx:" + b64, "v2:" + b64[:10], strings.Repeat("A", 8)} {
		if _, _, err := keyring.ParseKey(bad); err == nil {
			t.Errorf("ParseKey(%.12q) should fail", bad)
		}
	}
}

func TestNewValidates(t *testing.T) {
	t.Parallel()
	if _, err := keyring.New(1, map[int][]byte{2: key(t)}); err == nil {
		t.Error("current version must be in the ring")
	}
	if _, err := keyring.New(1, map[int][]byte{1: []byte("short")}); err == nil {
		t.Error("keys must be 32 bytes")
	}
}
