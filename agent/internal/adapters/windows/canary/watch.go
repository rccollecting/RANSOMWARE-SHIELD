package canary

import (
	"encoding/binary"
	"path/filepath"
	"sort"
	"time"
	"unicode/utf16"
)

// Watcher is the fallback detector that works without ETW: a directory
// watcher (ReadDirectoryChangesW) over the canary directories. Attackers kill
// telemetry first; this keeps canary_modified alive when the session dies.
type Watcher interface {
	// Set replaces the watched directories.
	Set(dirs []string) error
	// Events carries watcher events (FileEvent.Watcher is true).
	Events() <-chan FileEvent
}

const (
	defaultWatchGrace = time.Second
	// dedupeWindow is how close in time two sightings of one canary must be
	// to count as the same change.
	dedupeWindow = 2 * time.Second
)

// FILE_ACTION_* values of FILE_NOTIFY_INFORMATION.
const (
	actAdded      = 1
	actRemoved    = 2
	actModified   = 3
	actRenamedOld = 4
	actRenamedNew = 5
)

// parseNotify decodes a FILE_NOTIFY_INFORMATION chain read from dir. Created
// files are ignored; an old-name record pairs with the next new-name record.
// A malformed or truncated chain yields what was decoded before the damage.
func parseNotify(dir string, buf []byte, at time.Time) []FileEvent {
	var out []FileEvent
	var pendingOld string
	flushOld := func() {
		if pendingOld != "" {
			out = append(out, FileEvent{Op: OpRename, OldPath: pendingOld, At: at, Watcher: true})
			pendingOld = ""
		}
	}
	for off := 0; off+12 <= len(buf); {
		next := int(binary.LittleEndian.Uint32(buf[off:]))
		action := binary.LittleEndian.Uint32(buf[off+4:])
		n := int(binary.LittleEndian.Uint32(buf[off+8:]))
		if n%2 != 0 || off+12+n > len(buf) {
			break
		}
		u := make([]uint16, n/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(buf[off+12+2*i:])
		}
		path := filepath.Join(dir, string(utf16.Decode(u)))
		switch action {
		case actModified:
			flushOld()
			out = append(out, FileEvent{Op: OpWrite, Path: path, At: at, Watcher: true})
		case actRemoved:
			flushOld()
			out = append(out, FileEvent{Op: OpDelete, Path: path, At: at, Watcher: true})
		case actRenamedOld:
			flushOld()
			pendingOld = path
		case actRenamedNew:
			out = append(out, FileEvent{Op: OpRename, OldPath: pendingOld, Path: path, At: at, Watcher: true})
			pendingOld = ""
		default: // actAdded and unknown actions
			flushOld()
		}
		if next == 0 {
			break
		}
		off += next
	}
	flushOld()
	return out
}

// duplicateLocked reports whether ev repeats a sighting already counted:
// a watcher event shortly after the ETW stream (or an earlier watcher event)
// saw the same canary. ETW events are never dropped, so a late one still
// brings the PID.
func (s *Sensor) duplicateLocked(path string, ev FileEvent) bool {
	key := normPath(path)
	if !ev.Watcher {
		s.etwSeen[key] = ev.At
		return false
	}
	for _, seen := range []map[string]time.Time{s.etwSeen, s.wSeen} {
		if t, ok := seen[key]; ok && absDur(ev.At.Sub(t)) <= dedupeWindow {
			s.wSeen[key] = ev.At
			return true
		}
	}
	s.wSeen[key] = ev.At
	return false
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// Matches reports whether path is a deployed canary; the watcher uses it to
// forward only canary events.
func (s *Sensor) Matches(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.match(FileEvent{Path: path}) >= 0
}

// watchDirs returns the directories that hold live canaries, sorted.
func (s *Sensor) watchDirs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, r := range s.recs {
		d := filepath.Dir(r.Path)
		if !r.Retired && !seen[normPath(d)] {
			seen[normPath(d)] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Sensor) pointWatcher() {
	if s.cfg.Watch != nil {
		_ = s.cfg.Watch.Set(s.watchDirs())
	}
}
