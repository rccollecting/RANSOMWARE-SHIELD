// Package keyring seals secrets under a versioned master key. Every value is
// stored as "v<N>:" followed by nonce and AES-256-GCM ciphertext, and the
// version is also bound into the AAD, so a value cannot be relabeled to
// another key version (design 18.5).
package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Ring holds the current master key and, during a rotation window, the
// previous ones.
type Ring struct {
	current int
	keys    map[int][]byte
}

// New builds a Ring. current must be one of keys.
func New(current int, keys map[int][]byte) (*Ring, error) {
	for v, k := range keys {
		if v < 1 || len(k) != 32 {
			return nil, fmt.Errorf("keyring: key version %d must be >= 1 and 32 bytes", v)
		}
	}
	if _, ok := keys[current]; !ok {
		return nil, fmt.Errorf("keyring: current version %d has no key", current)
	}
	cp := make(map[int][]byte, len(keys))
	for v, k := range keys {
		cp[v] = append([]byte(nil), k...)
	}
	return &Ring{current: current, keys: cp}, nil
}

// ParseKey reads "v<N>:<base64>" or a bare base64 key (version 1).
func ParseKey(text string) (int, []byte, error) {
	text = strings.TrimSpace(text)
	version := 1
	if strings.HasPrefix(text, "v") {
		head, rest, ok := strings.Cut(text, ":")
		n, err := strconv.Atoi(strings.TrimPrefix(head, "v"))
		if !ok || err != nil || n < 1 {
			return 0, nil, errors.New("master key: bad version prefix, want v<N>:<base64>")
		}
		version, text = n, rest
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != 32 {
		return 0, nil, errors.New("master key must hold 32 bytes encoded in base64")
	}
	return version, key, nil
}

// Current is the version new values are sealed with.
func (r *Ring) Current() int { return r.current }

// Seal encrypts plaintext under the current key, bound to ctx and the version.
func (r *Ring) Seal(ctx, plaintext []byte) ([]byte, error) {
	gcm, err := newGCM(r.keys[r.current])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	out := append([]byte(fmt.Sprintf("v%d:", r.current)), nonce...)
	return gcm.Seal(out, nonce, plaintext, aad(r.current, ctx)), nil
}

// Open decrypts a value and returns the key version it carried (0 = legacy,
// the unversioned format sealed with legacyAAD under any key of the ring).
func (r *Ring) Open(ctx, legacyAAD, sealed []byte) ([]byte, int, error) {
	if v, ok := VersionOf(sealed); ok {
		if key, known := r.keys[v]; known {
			if pt, err := open(key, sealed[len(prefix(v)):], aad(v, ctx)); err == nil {
				return pt, v, nil
			}
		}
	}
	for _, key := range r.keys { // legacy values (or, 2^-24 of them, ones that look versioned)
		if pt, err := open(key, sealed, legacyAAD); err == nil {
			return pt, 0, nil
		}
	}
	return nil, 0, errors.New("cannot open sealed value")
}

// VersionOf reports the "v<N>:" prefix of a sealed value.
func VersionOf(sealed []byte) (int, bool) {
	if len(sealed) < 3 || sealed[0] != 'v' {
		return 0, false
	}
	end := 1
	for end < len(sealed) && end < 10 && sealed[end] >= '0' && sealed[end] <= '9' {
		end++
	}
	if end == 1 || end >= len(sealed) || sealed[end] != ':' {
		return 0, false
	}
	n, err := strconv.Atoi(string(sealed[1:end]))
	return n, err == nil && n >= 1
}

func prefix(v int) []byte { return []byte(fmt.Sprintf("v%d:", v)) }

func aad(version int, ctx []byte) []byte {
	return append([]byte(fmt.Sprintf("shield-kv1|%d|", version)), ctx...)
}

func open(key, nonceAndCT, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonceAndCT) < gcm.NonceSize() {
		return nil, errors.New("sealed value too short")
	}
	return gcm.Open(nil, nonceAndCT[:gcm.NonceSize()], nonceAndCT[gcm.NonceSize():], aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
