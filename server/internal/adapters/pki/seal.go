// Package pki holds the control plane PKI: the agent CAs, per-tenant signing
// keys and the at-rest encryption that protects their private keys.
package pki

import (
	"errors"
	"fmt"

	"ransomware-shield/server/internal/keyring"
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

// SealKey encrypts a private key with AES-256-GCM under the current master key
// version. The value is "v<N>:" + nonce + ciphertext; the AAD binds purpose,
// tenant id and version, so a ciphertext cannot be swapped between tenants,
// purposes or relabeled to another key version.
func SealKey(master *keyring.Ring, purpose Purpose, tenantID string, plaintext []byte) ([]byte, error) {
	return master.Seal(aad(purpose, tenantID), plaintext)
}

// OpenKey decrypts a SealKey result, or a value in the unversioned format of
// earlier releases.
func OpenKey(master *keyring.Ring, purpose Purpose, tenantID string, sealed []byte) ([]byte, error) {
	pt, _, err := master.Open(aad(purpose, tenantID), aad(purpose, tenantID), sealed)
	if err != nil {
		return nil, errors.New("cannot open sealed key")
	}
	return pt, nil
}

// Reseal re-encrypts sealed under the current version. It reports whether it
// changed anything: a value already at the current version is returned as is,
// which makes a rotation idempotent and resumable.
func Reseal(master *keyring.Ring, purpose Purpose, tenantID string, sealed []byte) ([]byte, bool, error) {
	pt, ver, err := master.Open(aad(purpose, tenantID), aad(purpose, tenantID), sealed)
	if err != nil {
		return nil, false, errors.New("cannot open sealed key")
	}
	if ver == master.Current() {
		return sealed, false, nil
	}
	out, err := master.Seal(aad(purpose, tenantID), pt)
	return out, err == nil, err
}

// aad is length-prefixed so purpose and tenant cannot be shifted into each other.
func aad(purpose Purpose, tenantID string) []byte {
	return []byte(fmt.Sprintf("shield-key-v1|%d:%s|%d:%s", len(purpose), purpose, len(tenantID), tenantID))
}
