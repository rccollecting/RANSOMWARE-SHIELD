package canary

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"ransomware-shield/agent/internal/domain"
)

const (
	stateKey = "canary_registry"
	// rotateAfter is how long a canary lives before its name is rotated.
	rotateAfter = 30 * 24 * time.Hour
	// muteWindow suppresses events on a path the agent itself is touching.
	muteWindow = 10 * time.Second
)

// Config wires the sensor. Resolver, FS, State and Now are required; Allow
// may be nil (nothing is allowlisted).
type Config struct {
	Tokens     []string
	Resolver   Resolver
	FS         FS
	State      StateStore
	Allow      Allowlist
	Now        func() time.Time
	SystemDirs []string
	// Roots reports cloud-synced roots; nil means none are known.
	Roots RootDetector
	// Intervals; zero means the defaults (60 s verify, 5 min upkeep, 10 s mute).
	VerifyEvery   time.Duration
	MaintainEvery time.Duration
	MuteWindow    time.Duration
	// Watch is the ReadDirectoryChangesW fallback; nil disables it.
	Watch Watcher
	// WatchGrace delays watcher events so the ETW twin can arrive first
	// (default 1 s).
	WatchGrace time.Duration
}

// Sensor deploys canaries and turns tampering into signals. It is safe for
// concurrent use.
type Sensor struct {
	cfg Config

	mu      sync.Mutex
	recs    []Record
	mutes   map[string]time.Time
	etwSeen map[string]time.Time // last ETW sighting per canary (dedupe)
	wSeen   map[string]time.Time // last watcher sighting per canary
	skipped []Skipped
}

// New builds a sensor and loads the registry saved by a previous run.
func New(cfg Config) *Sensor {
	s := &Sensor{cfg: cfg, mutes: map[string]time.Time{},
		etwSeen: map[string]time.Time{}, wSeen: map[string]time.Time{}}
	if raw, ok, err := cfg.State.State(stateKey); err == nil && ok {
		_ = json.Unmarshal(raw, &s.recs)
	}
	return s
}

// Records returns a copy of the deployed canaries.
func (s *Sensor) Records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Record(nil), s.recs...)
}

// Deploy places a canary in every resolved location that has none yet.
func (s *Sensor) Deploy() (Report, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rep := s.deployLocked()
	return rep, s.saveLocked()
}

func (s *Sensor) deployLocked() Report {
	var rep Report
	roots := s.syncRoots()
	for _, tok := range s.cfg.Tokens {
		locs, err := s.cfg.Resolver.Resolve(tok)
		if err != nil || len(locs) == 0 {
			rep.Unresolved = append(rep.Unresolved, tok)
			continue
		}
		for _, loc := range locs {
			s.placeLocation(loc, roots, &rep)
		}
	}
	s.skipped = rep.Skipped
	return rep
}

// unusable gives the reason dir cannot hold a canary (system directory or
// cloud-synced root), or "" when it can.
func (s *Sensor) unusable(dir string, roots []string) string {
	switch {
	case hasPrefixPath(dir, s.cfg.SystemDirs):
		return ReasonSystemDir
	case hasPrefixPath(dir, roots):
		return ReasonSynced
	}
	return ""
}

func (s *Sensor) placeLocation(loc Location, roots []string, rep *Report) {
	if reason := s.unusable(loc.Path, roots); reason != "" {
		rep.Skipped = append(rep.Skipped, Skipped{Path: loc.Path, Token: loc.Token, Reason: reason})
		// A skipped synced folder is covered from the profile root instead.
		if reason == ReasonSynced && loc.ProfileRoot != "" && s.unusable(loc.ProfileRoot, roots) == "" {
			s.placeAt(loc.ProfileRoot, loc.Token, rep)
		}
		return
	}
	s.placeAt(loc.Path, loc.Token, rep)
}

func (s *Sensor) placeAt(dir, token string, rep *Report) {
	if s.recordIn(dir) >= 0 {
		return
	}
	rec, reason := s.place(dir, token, 0)
	if reason != "" {
		rep.Skipped = append(rep.Skipped, Skipped{Path: dir, Token: token, Reason: reason})
		return
	}
	s.recs = append(s.recs, rec)
	rep.Placed = append(rep.Placed, rec.Path)
}

// place creates a canary in dir under the first free candidate name. It never
// overwrites: an occupied name is skipped.
func (s *Sensor) place(dir, token string, gen int) (Record, string) {
	for attempt := 0; attempt < len(namePool); attempt++ {
		path := filepath.Join(dir, candidateName(gen, attempt))
		rec, err := s.createAt(path, token, gen)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return Record{}, ReasonCreate
		}
		return rec, ""
	}
	return Record{}, ReasonNoName
}

func (s *Sensor) createAt(path, token string, gen int) (Record, error) {
	s.muteLocked(path)
	if err := s.cfg.FS.CreateExclusive(path, buildContent(filepath.Base(path), path)); err != nil {
		return Record{}, err
	}
	_ = s.cfg.FS.MarkHidden(path)
	id, err := s.cfg.FS.Identity(path)
	if err != nil {
		// Identity unknown, so the file is never deleted blindly.
		return Record{}, err
	}
	return Record{Path: path, Token: token, Size: id.Size, Hash: id.Hash, FileID: id.FileID, Gen: gen, Created: s.cfg.Now()}, nil
}

func (s *Sensor) recordIn(dir string) int {
	for i, r := range s.recs {
		if !r.Retired && samePath(filepath.Dir(r.Path), dir) {
			return i
		}
	}
	return -1
}

func (s *Sensor) muteLocked(path string) {
	w := s.cfg.MuteWindow
	if w == 0 {
		w = muteWindow
	}
	s.mutes[normPath(path)] = s.cfg.Now().Add(w)
}

func (s *Sensor) mutedLocked(path string, at time.Time) bool {
	until, ok := s.mutes[normPath(path)]
	return ok && !at.After(until)
}

// Handle turns a file event into a canary_modified signal when a process that
// is not allowlisted writes, renames or deletes a canary. Matching uses the
// path (new or old name) and, when present, the file id.
func (s *Sensor) Handle(ev FileEvent) (domain.Signal, bool) {
	if ev.Op != OpWrite && ev.Op != OpRename && ev.Op != OpDelete {
		return domain.Signal{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.match(ev)
	if i < 0 {
		return domain.Signal{}, false
	}
	if s.duplicateLocked(s.recs[i].Path, ev) || s.mutedLocked(s.recs[i].Path, ev.At) {
		return domain.Signal{}, false
	}
	if s.cfg.Allow != nil && s.cfg.Allow.AllowedPID(ev.PID) {
		return domain.Signal{}, false
	}
	return domain.Signal{Type: domain.CanaryModified, At: ev.At, PID: ev.PID}, true
}

func (s *Sensor) match(ev FileEvent) int {
	for i, r := range s.recs {
		if r.Retired {
			continue
		}
		if samePath(r.Path, ev.Path) || (ev.OldPath != "" && samePath(r.Path, ev.OldPath)) ||
			(ev.FileID != 0 && r.FileID == ev.FileID) {
			return i
		}
	}
	return -1
}

// Verify re-reads every canary and signals the ones that were deleted,
// replaced or changed (the 60 s backstop when the event stream missed it).
// A canary is reported once until Maintain restores it.
func (s *Sensor) Verify() []domain.Signal {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.Signal
	now := s.cfg.Now()
	for i := range s.recs {
		r := &s.recs[i]
		if r.Retired || r.Alerted || s.mutedLocked(r.Path, now) {
			continue
		}
		id, err := s.cfg.FS.Identity(r.Path)
		if err == nil && r.matches(id) {
			continue
		}
		r.Alerted = true
		out = append(out, domain.Signal{Type: domain.CanaryModified, At: now})
	}
	_ = s.saveLocked()
	return out
}

// Maintain is the agent's own upkeep: rotate old canaries, recreate missing
// ones and place canaries in locations that have none. Its file operations
// are muted so they never raise a signal.
func (s *Sensor) Maintain() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	s.retireSynced(s.syncRoots())
	for i := range s.recs {
		r := s.recs[i]
		if r.Retired {
			continue
		}
		switch _, err := s.cfg.FS.Identity(r.Path); {
		case now.Sub(r.Created) >= rotateAfter:
			if !s.removeIfMatches(r) {
				continue // replaced: leave it; Verify reports canary_modified
			}
			if nr, reason := s.place(filepath.Dir(r.Path), r.Token, r.Gen+1); reason == "" {
				s.recs[i] = nr
			}
		case errors.Is(err, fs.ErrNotExist):
			if nr, err := s.createAt(r.Path, r.Token, r.Gen); err == nil {
				s.recs[i] = nr
			} else if nr, reason := s.place(filepath.Dir(r.Path), r.Token, r.Gen+1); reason == "" {
				s.recs[i] = nr
			}
		}
	}
	s.deployLocked()
	return s.saveLocked()
}

// removeIfMatches deletes the canary only when the file on disk is still the
// one recorded (size, hash and, when known, file id). A file that is gone
// counts as removed. Anything else may now be user data or attacker-replaced:
// it is left alone and false is returned.
func (s *Sensor) removeIfMatches(r Record) bool {
	id, err := s.cfg.FS.Identity(r.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil || !r.matches(id) {
		return false
	}
	s.muteLocked(r.Path)
	return s.cfg.FS.Remove(r.Path) == nil
}

// matches reports whether id is the identity this record was created with.
func (r Record) matches(id Identity) bool {
	return id.Hash == r.Hash && id.Size == r.Size && (id.FileID == 0 || r.FileID == 0 || id.FileID == r.FileID)
}

func (s *Sensor) saveLocked() error {
	raw, err := json.Marshal(s.recs)
	if err != nil {
		return err
	}
	return s.cfg.State.PutState(stateKey, raw)
}

// normPath makes Windows paths comparable: slashes, case, no trailing slash.
func normPath(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	return strings.ToLower(strings.TrimRight(p, `\`))
}

func samePath(a, b string) bool { return a != "" && b != "" && normPath(a) == normPath(b) }

// underPath reports whether p is dir or inside it.
func underPath(p, dir string) bool {
	p, dir = normPath(p), normPath(dir)
	return dir != "" && (p == dir || strings.HasPrefix(p, dir+`\`))
}

func hasPrefixPath(p string, dirs []string) bool {
	for _, d := range dirs {
		if underPath(p, d) {
			return true
		}
	}
	return false
}
