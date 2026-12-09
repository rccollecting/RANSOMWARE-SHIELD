package store

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// RulesFileName is the signed rules envelope inside the agent data dir.
const RulesFileName = "rules.signed.json"

// RulesFile keeps the last valid signed rules envelope as a file. The file
// holds the envelope, never decoded rules, so every load verifies it again.
type RulesFile struct{ path string }

// NewRulesFile returns a store at dir/RulesFileName.
func NewRulesFile(dir string) *RulesFile { return &RulesFile{path: filepath.Join(dir, RulesFileName)} }

// Load returns the stored envelope, or nil, nil when there is none.
func (r *RulesFile) Load() ([]byte, error) {
	raw, err := os.ReadFile(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return raw, err
}

// Save replaces the file atomically (temp file then rename), so a crash
// leaves the previous valid envelope in place.
func (r *RulesFile) Save(raw []byte) error {
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
