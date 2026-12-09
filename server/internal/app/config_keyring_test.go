package app

import (
	"bytes"
	"encoding/base64"
	"testing"

	"ransomware-shield/server/internal/keyring"
)

func TestConfigKeyringLoadsCurrentAndPreviousKeysFromFiles(t *testing.T) {
	t.Parallel()
	k1 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	k2 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	cfg, err := Load(env(map[string]string{
		"POSTGRES_PASSWORD_FILE":          writeSecret(t, "pw", "pw", 0o400),
		"SHIELD_MASTER_KEY_FILE":          writeSecret(t, "cur", "v2:"+k2+"\n", 0o400),
		"SHIELD_MASTER_KEY_PREVIOUS_FILE": writeSecret(t, "prev", k1+"\n", 0o400),
	}))
	if err != nil {
		t.Fatal(err)
	}
	ring, err := cfg.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	if ring.Current() != 2 {
		t.Errorf("current = %d, want 2", ring.Current())
	}
	old, _ := keyring.New(1, map[int][]byte{1: bytes.Repeat([]byte{1}, 32)})
	sealedOld, _ := old.Seal([]byte("c"), []byte("x"))
	if _, _, err := ring.Open([]byte("c"), nil, sealedOld); err != nil {
		t.Errorf("previous key must open v1 values during the window: %v", err)
	}
}

func TestConfigKeyringRejectsPreviousWithSameOrNewerVersion(t *testing.T) {
	t.Parallel()
	k := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	cfg, err := Load(env(map[string]string{
		"POSTGRES_PASSWORD_FILE":          writeSecret(t, "pw", "pw", 0o400),
		"SHIELD_MASTER_KEY_FILE":          writeSecret(t, "cur", k, 0o400),
		"SHIELD_MASTER_KEY_PREVIOUS_FILE": writeSecret(t, "prev", k, 0o400),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Keyring(); err == nil {
		t.Error("a previous key with the same version as the current one is a misconfiguration")
	}
}
