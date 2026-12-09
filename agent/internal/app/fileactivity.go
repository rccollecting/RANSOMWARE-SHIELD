package app

import (
	"strconv"
	"strings"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// FileOp is the kind of file activity a sensor observed.
type FileOp uint8

// File operations.
const (
	FileCreate FileOp = iota + 1
	FileWrite
	FileRename
	FileDelete
)

// FileObservation is one file operation attributed to a process. It is
// platform neutral: adapters translate ETW events into it. For FileRename,
// Path is the new name and OldPath the previous one when known. A write whose
// path could not be resolved has an empty Path.
type FileObservation struct {
	Op      FileOp
	PID     uint32
	At      time.Time
	Path    string
	OldPath string
}

// FileFinding is a signal plus the volume that justified it (Signal has no
// field for it): the number of operations and distinct folders seen.
type FileFinding struct {
	Signal  domain.Signal
	Count   int
	Folders int
}

// FileActivityConfig holds the aggregation parameters (design 4.2 and 4.3).
type FileActivityConfig struct {
	Window time.Duration
	// MassOps and MassFolders: writes plus renames, in at least that many folders.
	MassOps     int
	MassFolders int
	// ExtBurstRenames: renames to the same new extension.
	ExtBurstRenames int
	// NoteFolders: the same note-like file name created in that many folders.
	NoteFolders int
	// NoteExtensions are the extensions a same-name note may have (with dot).
	NoteExtensions []string
	// NotePatterns are lowercase substrings of file names that are ransom
	// notes by themselves, even in a single folder.
	NotePatterns []string
	// MaxPIDs bounds the processes tracked at once.
	MaxPIDs int
}

// DefaultFileActivityConfig returns the design defaults: 200 operations in 5
// folders, 50 renames to one new extension, a note in 5 folders, all in 10 s.
func DefaultFileActivityConfig() FileActivityConfig {
	return FileActivityConfig{
		Window:          10 * time.Second,
		MassOps:         200,
		MassFolders:     5,
		ExtBurstRenames: 50,
		NoteFolders:     5,
		NoteExtensions:  []string{".txt", ".html", ".htm", ".hta", ".rtf"},
		NotePatterns: []string{
			"decrypt", "how_to_recover", "how-to-recover", "restore_files", "restore-files",
			"recover_files", "recover-files", "ransom", "your_files", "read_me_to_restore",
			"files_encrypted", "encrypted_files",
		},
		MaxPIDs: 1024,
	}
}

type fileEv struct {
	at       time.Time
	op       FileOp
	folder   string // lowercase; empty when the path was unresolved
	newExt   string // set for renames that changed the extension
	noteName string // set for note-like creations
}

type pidWindow struct {
	events   []fileEv // queue, oldest first
	ops      int      // writes and renames in the window
	folders  map[string]int
	unknown  int // writes and renames without a resolved path
	exts     map[string]int
	notes    map[string]map[string]int // name -> folder -> count
	lastSeen time.Time
	lastEmit map[domain.SignalType]time.Time
}

func newPIDWindow() *pidWindow {
	return &pidWindow{
		folders:  map[string]int{},
		exts:     map[string]int{},
		notes:    map[string]map[string]int{},
		lastEmit: map[domain.SignalType]time.Time{},
	}
}

// FileActivity aggregates file operations per PID over a sliding window and
// emits mass_file_modification, extension_change_burst and
// ransom_note_created. It is pure logic with no I/O and is not safe for
// concurrent use.
type FileActivity struct {
	cfg  FileActivityConfig
	pids map[uint32]*pidWindow
	ext  map[string]bool
}

// NewFileActivity returns an aggregator for cfg.
func NewFileActivity(cfg FileActivityConfig) *FileActivity {
	d := DefaultFileActivityConfig()
	if cfg.Window <= 0 {
		cfg.Window = d.Window
	}
	if cfg.MaxPIDs <= 0 {
		cfg.MaxPIDs = d.MaxPIDs
	}
	a := &FileActivity{cfg: cfg, pids: map[uint32]*pidWindow{}, ext: map[string]bool{}}
	for _, e := range cfg.NoteExtensions {
		a.ext[strings.ToLower(e)] = true
	}
	return a
}

// Tracked is the number of processes currently tracked.
func (a *FileActivity) Tracked() int { return len(a.pids) }

// Forget drops the state of a process that ended.
func (a *FileActivity) Forget(pid uint32) { delete(a.pids, pid) }

// maxQueue bounds the events kept per process. Thresholds are fired as soon
// as they are reached, so keeping a few times the largest one is enough.
func (a *FileActivity) maxQueue() int { return 4 * max(a.cfg.MassOps, a.cfg.ExtBurstRenames, 16) }

// Observe records o and returns the findings it completes, if any.
func (a *FileActivity) Observe(o FileObservation) []FileFinding {
	if o.PID == 0 {
		return nil
	}
	ev, ok := a.classify(o)
	if !ok {
		return nil
	}
	w := a.window(o.PID)
	if o.At.After(w.lastSeen) {
		w.lastSeen = o.At
	}
	a.expire(w, w.lastSeen)
	a.push(w, ev)
	return a.evaluate(w, o, ev)
}

func (a *FileActivity) window(pid uint32) *pidWindow {
	if w, ok := a.pids[pid]; ok {
		return w
	}
	if len(a.pids) >= a.cfg.MaxPIDs {
		var oldest uint32
		var oldestAt time.Time
		first := true
		for p, w := range a.pids {
			if first || w.lastSeen.Before(oldestAt) {
				oldest, oldestAt, first = p, w.lastSeen, false
			}
		}
		delete(a.pids, oldest)
	}
	w := newPIDWindow()
	a.pids[pid] = w
	return w
}

func (a *FileActivity) classify(o FileObservation) (fileEv, bool) {
	ev := fileEv{at: o.At, op: o.Op}
	switch o.Op {
	case FileWrite:
		ev.folder = folderOf(o.Path)
	case FileRename:
		ev.folder = folderOf(o.Path)
		if o.OldPath != "" {
			newExt, oldExt := extOf(o.Path), extOf(o.OldPath)
			if newExt != "" && newExt != oldExt {
				ev.newExt = newExt
			}
		}
	case FileCreate:
		name := nameOf(o.Path)
		if name == "" || !a.noteLike(name) {
			return fileEv{}, false
		}
		ev.folder, ev.noteName = folderOf(o.Path), name
	default:
		return fileEv{}, false
	}
	return ev, true
}

// noteLike reports whether name could be a ransom note, by extension or by
// a known pattern.
func (a *FileActivity) noteLike(name string) bool {
	return a.ext[extOf(name)] || a.knownNote(name)
}

func (a *FileActivity) knownNote(name string) bool {
	for _, p := range a.cfg.NotePatterns {
		if strings.Contains(name, p) {
			return true
		}
	}
	return false
}

func (a *FileActivity) push(w *pidWindow, ev fileEv) {
	w.events = append(w.events, ev)
	a.account(w, ev, +1)
	for len(w.events) > a.maxQueue() {
		a.pop(w)
	}
}

func (a *FileActivity) pop(w *pidWindow) {
	a.account(w, w.events[0], -1)
	w.events = w.events[1:]
	if len(w.events) == 0 {
		w.events = nil // release the backing array
	}
}

func (a *FileActivity) expire(w *pidWindow, now time.Time) {
	for len(w.events) > 0 && !w.events[0].at.After(now.Add(-a.cfg.Window)) {
		a.pop(w)
	}
}

// account adds (d=+1) or removes (d=-1) ev from the running counters.
func (a *FileActivity) account(w *pidWindow, ev fileEv, d int) {
	if ev.noteName != "" {
		bump(w.notes, ev.noteName, ev.folder, d)
		return
	}
	w.ops += d
	if ev.folder == "" {
		w.unknown += d
	} else {
		addCount(w.folders, ev.folder, d)
	}
	if ev.newExt != "" {
		addCount(w.exts, ev.newExt, d)
	}
}

func addCount(m map[string]int, k string, d int) {
	if m[k] += d; m[k] <= 0 {
		delete(m, k)
	}
}

func bump(m map[string]map[string]int, name, folder string, d int) {
	inner := m[name]
	if inner == nil {
		inner = map[string]int{}
		m[name] = inner
	}
	addCount(inner, folder, d)
	if len(inner) == 0 {
		delete(m, name)
	}
}

func (a *FileActivity) evaluate(w *pidWindow, o FileObservation, ev fileEv) []FileFinding {
	var out []FileFinding
	emit := func(t domain.SignalType, count, folders int, evidence ...string) {
		if last, ok := w.lastEmit[t]; ok && o.At.Sub(last) < a.cfg.Window {
			return
		}
		w.lastEmit[t] = o.At
		out = append(out, FileFinding{Signal: domain.Signal{Type: t, At: o.At, PID: o.PID, Evidence: domain.NewEvidence(evidence...)}, Count: count, Folders: folders})
	}
	if ev.noteName != "" {
		n := len(w.notes[ev.noteName])
		if n >= a.cfg.NoteFolders || a.knownNote(ev.noteName) {
			emit(domain.RansomNoteCreated, n, n, "folders", strconv.Itoa(n), "name", ev.noteName)
		}
		return out
	}
	// Folder breadth cannot be proven when paths are unresolved (for example
	// after create-flood evictions), so volume alone then suffices: fail closed.
	if w.ops >= a.cfg.MassOps && (len(w.folders) >= a.cfg.MassFolders || w.unknown >= a.cfg.MassOps) {
		emit(domain.MassFileModification, w.ops, len(w.folders),
			"operations", strconv.Itoa(w.ops), "folders", strconv.Itoa(len(w.folders)))
	}
	if ev.newExt != "" && w.exts[ev.newExt] >= a.cfg.ExtBurstRenames {
		emit(domain.ExtensionChangeBurst, w.exts[ev.newExt], len(w.folders),
			"renames", strconv.Itoa(w.exts[ev.newExt]), "new_extension", ev.newExt, "folders", strconv.Itoa(len(w.folders)))
	}
	return out
}

func sepIndex(p string) int { return strings.LastIndexAny(p, `\/`) }

func folderOf(p string) string {
	if p == "" {
		return ""
	}
	i := sepIndex(p)
	if i < 0 {
		return "."
	}
	return strings.ToLower(p[:i])
}

func nameOf(p string) string { return strings.ToLower(p[sepIndex(p)+1:]) }

// extOf returns the lowercase extension with its dot, or "".
func extOf(p string) string {
	n := nameOf(p)
	if i := strings.LastIndexByte(n, '.'); i > 0 {
		return n[i:]
	}
	return ""
}
