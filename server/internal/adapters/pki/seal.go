// Package pki holds the control plane PKI: the agent CAs, per-tenant signing
// keys and the at-rest encryption that protects their private keys.
package pki

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// Purpose names what a sealed key is for. It is bound into the AAD, so a
// ciphertext cannot be reused for another purpose.
type Purpose string

// Key purposes.
const (
	PurposeRootCA        Purpose = "root-ca"
	PurposeIssuingCA     Purpose = "issuing-ca"
	PurposeTenantSigning Purpose = "tenant-signing"
	PurposeNATSAccount   Purpose = "nats-account"
)

// SealKey encrypts a private key with AES-256-GCM under the master key. The
// AAD binds purpose and tenant id, so a ciphertext cannot be swapped between
// tenants or purposes. The random nonce is prepended.
func SealKey(master []byte, purpose Purpose, tenantID string, plaintext []byte) ([]byte, error) {
	gcm, err := newGCM(master)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, aad(purpose, tenantID)), nil
}

// OpenKey decrypts a SealKey result.
func OpenKey(master []byte, purpose Purpose, tenantID string, sealed []byte) ([]byte, error) {
	gcm, err := newGCM(master)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("sealed key too short")
	}
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, aad(purpose, tenantID))
	if err != nil {
		return nil, errors.New("cannot open sealed key")
	}
	return pt, nil
}

// aad is length-prefixed so purpose and tenant cannot be shifted into each other.
func aad(purpose Purpose, tenantID string) []byte {
	return []byte(fmt.Sprintf("shield-key-v1|%d:%s|%d:%s", len(purpose), purpose, len(tenantID), tenantID))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("master key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
