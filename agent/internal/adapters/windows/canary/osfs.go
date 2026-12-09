package canary

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
)

// OSFS is the real file system. Hidden attributes and file ids are
// platform specific (see attrs_*.go).
type OSFS struct{}

// CreateExclusive writes data to a new file and fails if path exists.
func (OSFS) CreateExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

// Remove deletes the file.
func (OSFS) Remove(path string) error { return os.Remove(path) }

// Identity returns size, SHA-256 and the file id of path.
func (OSFS) Identity(path string) (Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Identity{}, err
	}
	sum := sha256.Sum256(data)
	return Identity{Size: int64(len(data)), Hash: hex.EncodeToString(sum[:]), FileID: fileID(path)}, nil
}

// MarkHidden applies the decoy attributes (hidden, system, not indexed).
func (OSFS) MarkHidden(path string) error { return markHidden(path) }
