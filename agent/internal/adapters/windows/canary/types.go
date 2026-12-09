// Package canary is the decoy-file sensor (design 4.2): it places plausible
// office files in the locations the policy names, records their identity in
// the agent store, and turns a write, rename or delete by a process that is
// not allowlisted into a canary_modified signal. Reads never signal.
//
// The logic is platform neutral and tested with fakes; only the host
// resolver, the registry readers and file attributes are Windows specific.
package canary

import "time"

// Location is one concrete directory a policy token resolved to.
// ProfileRoot is the owning user profile directory, or "" for locations that
// belong to no profile (drive roots, shares, public documents). It is the
// fallback placement when the location itself is not usable.
type Location struct {
	Token       string
	Path        string
	ProfileRoot string
}

// Resolver turns one policy location token into real paths on this host. A
// token with no result is reported as unresolved and skipped.
type Resolver interface {
	Resolve(token string) ([]Location, error)
}

// Allowlist tells whether a process is allowlisted (backup, AV, indexers).
type Allowlist interface {
	AllowedPID(pid uint32) bool
}

// StateStore persists the canary registry; *store.Store satisfies it.
type StateStore interface {
	PutState(key string, v []byte) error
	State(key string) ([]byte, bool, error)
}

// Identity is what the sensor remembers about a file on disk.
type Identity struct {
	Size   int64
	Hash   string
	FileID uint64 // 0 when the platform cannot provide one
}

// FS is the file system the sensor writes to. CreateExclusive must fail when
// the path already exists so a user file is never overwritten.
type FS interface {
	CreateExclusive(path string, data []byte) error
	Remove(path string) error
	Identity(path string) (Identity, error)
	MarkHidden(path string) error
}

// Op is the kind of file activity.
type Op uint8

// File operations. Only OpWrite, OpRename and OpDelete can signal.
const (
	OpCreate Op = iota + 1
	OpWrite
	OpRename
	OpDelete
)

// FileEvent is one file activity with its attributed process. Path is the new
// name for a rename and OldPath the previous one. FileID is optional.
type FileEvent struct {
	Op      Op
	PID     uint32
	At      time.Time
	Path    string
	OldPath string
	FileID  uint64
	// Watcher marks an event from the ReadDirectoryChangesW fallback: it has
	// no PID and is dropped when the ETW stream already reported the change.
	Watcher bool
}

// Record is one deployed canary as stored in the agent store.
type Record struct {
	Path    string    `json:"path"`
	Token   string    `json:"token"`
	Size    int64     `json:"size"`
	Hash    string    `json:"hash"`
	FileID  uint64    `json:"file_id,omitempty"`
	Gen     int       `json:"gen"`
	Created time.Time `json:"created"`
	Alerted bool      `json:"alerted,omitempty"`
	Retired bool      `json:"retired,omitempty"`
}

// Skip reasons.
const (
	ReasonSystemDir = "system_dir"
	ReasonSynced    = "cloud_synced"
	ReasonNoName    = "no_free_name"
	ReasonCreate    = "create_failed"
)

// Skipped is a location where no canary was placed, and why.
type Skipped struct {
	Path   string
	Token  string
	Reason string
}

// Report is the outcome of a Deploy or Maintain pass.
type Report struct {
	Placed     []string
	Skipped    []Skipped
	Unresolved []string
}
