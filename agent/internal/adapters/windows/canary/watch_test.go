package canary

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
	"unicode/utf16"

	"ransomware-shield/agent/internal/domain"
)

type notifyEntry struct {
	action uint32
	name   string
}

// notifyBuf builds a FILE_NOTIFY_INFORMATION chain.
func notifyBuf(entries ...notifyEntry) []byte {
	var out []byte
	for i, e := range entries {
		name := utf16.Encode([]rune(e.name))
		size := 12 + 2*len(name)
		pad := (4 - size%4) % 4
		rec := make([]byte, size+pad)
		if i < len(entries)-1 {
			binary.LittleEndian.PutUint32(rec[0:], uint32(len(rec)))
		}
		binary.LittleEndian.PutUint32(rec[4:], e.action)
		binary.LittleEndian.PutUint32(rec[8:], uint32(2*len(name)))
		for j, c := range name {
			binary.LittleEndian.PutUint16(rec[12+2*j:], c)
		}
		out = append(out, rec...)
	}
	return out
}

func TestParseNotifyMapsActionsAndPairsRenames(t *testing.T) {
	at := time.Unix(50, 0)
	dir := `C:\d`
	buf := notifyBuf(
		notifyEntry{1, "new.txt"},       // added: ignored
		notifyEntry{3, "a.docx"},        // modified
		notifyEntry{2, "b.docx"},        // removed
		notifyEntry{4, "c.docx"},        // rename old
		notifyEntry{5, "c.docx.locked"}, // rename new
		notifyEntry{4, "gone.docx"},     // rename old, moved out, no new name
	)
	got := parseNotify(dir, buf, at)
	want := []FileEvent{
		{Op: OpWrite, Path: `C:\d\a.docx`, At: at, Watcher: true},
		{Op: OpDelete, Path: `C:\d\b.docx`, At: at, Watcher: true},
		{Op: OpRename, OldPath: `C:\d\c.docx`, Path: `C:\d\c.docx.locked`, At: at, Watcher: true},
		{Op: OpRename, OldPath: `C:\d\gone.docx`, At: at, Watcher: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := parseNotify(dir, buf[:7], at); len(got) != 0 {
		t.Errorf("truncated buffer must yield nothing, got %+v", got)
	}
}

func TestWatcherEventIsDroppedWhenETWSawTheSameCanary(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	c := rep.Placed[0]
	at := r.clk.t

	// ETW saw an allowlisted writer 200 ms ago: the PID-less echo must not signal.
	if _, ok := r.s.Handle(FileEvent{Op: OpWrite, PID: 100, Path: c, At: at.Add(-200 * time.Millisecond)}); ok {
		t.Fatal("allowlisted ETW event signalled")
	}
	if _, ok := r.s.Handle(FileEvent{Op: OpWrite, Path: c, At: at, Watcher: true}); ok {
		t.Error("watcher echo of an ETW-seen event must be deduped")
	}
	// A different canary the ETW stream did not see still signals.
	other := rep.Placed[1]
	sig, ok := r.s.Handle(FileEvent{Op: OpWrite, Path: other, At: at, Watcher: true})
	if !ok || sig.Type != domain.CanaryModified || sig.PID != 0 {
		t.Errorf("watcher-only detection failed: %+v %v", sig, ok)
	}
	// Old ETW sightings do not suppress a later, independent change.
	if _, ok := r.s.Handle(FileEvent{Op: OpWrite, Path: c, At: at.Add(time.Minute), Watcher: true}); !ok {
		t.Error("stale ETW sighting suppressed a new watcher event")
	}
}

func TestETWAfterWatcherStillSignalsWithAttribution(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	c := rep.Placed[0]
	if _, ok := r.s.Handle(FileEvent{Op: OpWrite, Path: c, At: r.clk.t, Watcher: true}); !ok {
		t.Fatal("watcher event did not signal")
	}
	sig, ok := r.s.Handle(FileEvent{Op: OpWrite, PID: 321, Path: c, At: r.clk.t})
	if !ok || sig.PID != 321 {
		t.Errorf("late ETW event must still carry the PID: %+v %v", sig, ok)
	}
}

func TestMatchesRecognisesDeployedCanariesOnly(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	if !r.s.Matches(rep.Placed[0]) || !r.s.Matches(filepath.ToSlash(rep.Placed[0])) {
		t.Error("deployed canary not matched")
	}
	if r.s.Matches(filepath.Join(r.docs, "notes.txt")) {
		t.Error("unrelated file matched")
	}
}

type fakeWatcher struct {
	ch   chan FileEvent
	dirs chan []string
}

func (f *fakeWatcher) Set(dirs []string) error  { f.dirs <- dirs; return nil }
func (f *fakeWatcher) Events() <-chan FileEvent { return f.ch }

func TestRunFallsBackToWatcherAndDedupesAgainstETW(t *testing.T) {
	fw := &fakeWatcher{ch: make(chan FileEvent, 4), dirs: make(chan []string, 8)}
	r := newRig(t, func(c *Config) {
		c.Now = time.Now
		c.Watch = fw
		c.WatchGrace = 100 * time.Millisecond
		c.VerifyEvery = time.Hour
		c.MaintainEvery = time.Hour
		c.MuteWindow = time.Millisecond
	})
	events := make(chan FileEvent, 2)
	out := make(chan domain.Signal, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.s.Run(ctx, events, out) }()

	select {
	case dirs := <-fw.dirs:
		want := map[string]bool{normPath(r.docs): true, normPath(r.desk): true}
		if len(dirs) != 2 || !want[normPath(dirs[0])] || !want[normPath(dirs[1])] {
			t.Fatalf("watched dirs = %v", dirs)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher was never pointed at the canary directories")
	}
	time.Sleep(20 * time.Millisecond)
	recs := r.s.Records()

	// ETW dead: the watcher alone must raise the signal.
	fw.ch <- FileEvent{Op: OpWrite, Path: recs[0].Path, At: time.Now(), Watcher: true}
	select {
	case sig := <-out:
		if sig.Type != domain.CanaryModified || sig.PID != 0 {
			t.Fatalf("fallback signal = %+v", sig)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no fallback signal")
	}

	// ETW alive: both sources see the same write, exactly one signal (with PID).
	_ = os.WriteFile(recs[1].Path, []byte("x"), 0o644)
	events <- FileEvent{Op: OpWrite, PID: 555, Path: recs[1].Path, At: time.Now()}
	fw.ch <- FileEvent{Op: OpWrite, Path: recs[1].Path, At: time.Now(), Watcher: true}
	sig := <-out
	if sig.PID != 555 {
		t.Fatalf("first signal should be the ETW one, got %+v", sig)
	}
	select {
	case dup := <-out:
		t.Errorf("duplicate signal %+v", dup)
	case <-time.After(400 * time.Millisecond):
	}
}
