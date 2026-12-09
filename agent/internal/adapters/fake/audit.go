package fake

import (
	"sync"

	"ransomware-shield/agent/internal/ports"
)

var _ ports.AuditLog = (*Audit)(nil)

// Audit is an in-memory AuditLog that records entries without chaining.
type Audit struct {
	mu      sync.Mutex
	entries []ports.AuditEntry
}

// Append implements ports.AuditLog.
func (a *Audit) Append(kind string, detail map[string]string) (ports.AuditEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := ports.AuditEntry{Seq: uint64(len(a.entries) + 1), Kind: kind, Detail: detail}
	a.entries = append(a.entries, e)
	return e, nil
}

// Entries returns the recorded entries.
func (a *Audit) Entries() []ports.AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]ports.AuditEntry(nil), a.entries...)
}
