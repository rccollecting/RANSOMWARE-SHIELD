package app_test

import (
	"fmt"
	"testing"
	"time"

	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

var faBase = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func newFA() *app.FileActivity { return app.NewFileActivity(app.DefaultFileActivityConfig()) }

func dirPath(i int, name string) string { return fmt.Sprintf(`C:\Users\bob\dir%02d\%s`, i, name) }

func writeObs(pid uint32, at time.Time, path string) app.FileObservation {
	return app.FileObservation{Op: app.FileWrite, PID: pid, At: at, Path: path}
}

func renameObs(pid uint32, at time.Time, from, to string) app.FileObservation {
	return app.FileObservation{Op: app.FileRename, PID: pid, At: at, Path: to, OldPath: from}
}

func createObs(pid uint32, at time.Time, path string) app.FileObservation {
	return app.FileObservation{Op: app.FileCreate, PID: pid, At: at, Path: path}
}

// feed observes all and returns every finding in order.
func feed(a *app.FileActivity, obs []app.FileObservation) []app.FileFinding {
	var out []app.FileFinding
	for _, o := range obs {
		out = append(out, a.Observe(o)...)
	}
	return out
}

func ofType(fs []app.FileFinding, t domain.SignalType) []app.FileFinding {
	var out []app.FileFinding
	for _, f := range fs {
		if f.Signal.Type == t {
			out = append(out, f)
		}
	}
	return out
}

func TestMassModificationFiresAt200WritesAcross5Folders(t *testing.T) {
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 200; i++ {
		obs = append(obs, writeObs(500, faBase.Add(time.Duration(i)*20*time.Millisecond), dirPath(i%5, fmt.Sprintf("f%d.docx", i))))
	}
	got := ofType(feed(a, obs), domain.MassFileModification)
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	f := got[0]
	if f.Signal.PID != 500 || f.Count < 200 || f.Folders != 5 {
		t.Fatalf("finding = %+v", f)
	}
}

func TestMassModificationNotBelowThresholds(t *testing.T) {
	// 199 operations across 5 folders: one short.
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 199; i++ {
		obs = append(obs, writeObs(500, faBase.Add(time.Duration(i)*20*time.Millisecond), dirPath(i%5, "f.docx")))
	}
	if got := feed(a, obs); len(got) != 0 {
		t.Fatalf("199 ops produced %+v", got)
	}
	// 400 operations but in only 4 folders: not enough breadth.
	b := newFA()
	obs = nil
	for i := 0; i < 400; i++ {
		obs = append(obs, writeObs(501, faBase.Add(time.Duration(i)*10*time.Millisecond), dirPath(i%4, "f.docx")))
	}
	if got := ofType(feed(b, obs), domain.MassFileModification); len(got) != 0 {
		t.Fatalf("4 folders produced %+v", got)
	}
}

func TestMassModificationCountsRenamesAndSlidesTheWindow(t *testing.T) {
	a := newFA()
	var obs []app.FileObservation
	// 100 events, a 9 s pause, then 100 more: all still inside one sliding 10 s window
	// at the end only if they span < 10 s. First half at 0..1 s, second half at 9..10 s.
	for i := 0; i < 100; i++ {
		obs = append(obs, writeObs(7, faBase.Add(time.Duration(i)*10*time.Millisecond), dirPath(i%5, "a.txt")))
	}
	for i := 0; i < 100; i++ {
		obs = append(obs, renameObs(7, faBase.Add(9*time.Second+time.Duration(i)*10*time.Millisecond), dirPath(i%5, "a.txt"), dirPath(i%5, "a.txt")))
	}
	if got := ofType(feed(a, obs), domain.MassFileModification); len(got) != 1 {
		t.Fatalf("a burst split across a fixed window boundary must still fire, got %d", len(got))
	}
	// Same events but 12 s apart: the first half expired, no signal.
	b := newFA()
	obs = nil
	for i := 0; i < 100; i++ {
		obs = append(obs, writeObs(8, faBase.Add(time.Duration(i)*10*time.Millisecond), dirPath(i%5, "a.txt")))
	}
	for i := 0; i < 100; i++ {
		obs = append(obs, writeObs(8, faBase.Add(12*time.Second+time.Duration(i)*10*time.Millisecond), dirPath(i%5, "a.txt")))
	}
	if got := feed(b, obs); len(got) != 0 {
		t.Fatalf("expired events must not count: %+v", got)
	}
}

func TestMassModificationIsAggregatedPerPID(t *testing.T) {
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 240; i++ { // 120 per PID: neither crosses 200
		obs = append(obs, writeObs(uint32(10+i%2), faBase.Add(time.Duration(i)*10*time.Millisecond), dirPath(i%5, "f.txt")))
	}
	if got := feed(a, obs); len(got) != 0 {
		t.Fatalf("activity of two processes was merged: %+v", got)
	}
}

func TestMassModificationDoesNotRefireInsideTheSameBurst(t *testing.T) {
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 600; i++ {
		obs = append(obs, writeObs(9, faBase.Add(time.Duration(i)*5*time.Millisecond), dirPath(i%6, "f.txt")))
	}
	if got := ofType(feed(a, obs), domain.MassFileModification); len(got) != 1 {
		t.Fatalf("findings = %d, want 1 per burst", len(got))
	}
	// A later, separate burst (after the window) fires again.
	later := faBase.Add(30 * time.Second)
	obs = nil
	for i := 0; i < 250; i++ {
		obs = append(obs, writeObs(9, later.Add(time.Duration(i)*5*time.Millisecond), dirPath(i%6, "f.txt")))
	}
	if got := ofType(feed(a, obs), domain.MassFileModification); len(got) != 1 {
		t.Fatalf("second burst findings = %d, want 1", len(got))
	}
}

func TestUnresolvedPathsFailClosedOnVolume(t *testing.T) {
	// A flood of creates evicts path mappings: writes arrive without a path.
	// Folder breadth cannot be proven, so volume alone must be enough.
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 200; i++ {
		obs = append(obs, writeObs(77, faBase.Add(time.Duration(i)*10*time.Millisecond), ""))
	}
	got := ofType(feed(a, obs), domain.MassFileModification)
	if len(got) != 1 || got[0].Signal.PID != 77 {
		t.Fatalf("findings = %+v", got)
	}
	// Fewer than the threshold of pathless writes stays quiet.
	b := newFA()
	obs = nil
	for i := 0; i < 150; i++ {
		obs = append(obs, writeObs(78, faBase.Add(time.Duration(i)*10*time.Millisecond), ""))
	}
	if got := feed(b, obs); len(got) != 0 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestExtensionChangeBurstAt50RenamesToSameNewExtension(t *testing.T) {
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 50; i++ {
		from := dirPath(i%3, fmt.Sprintf("doc%d.docx", i))
		obs = append(obs, renameObs(321, faBase.Add(time.Duration(i)*50*time.Millisecond), from, from+".LOCKED"))
	}
	got := ofType(feed(a, obs), domain.ExtensionChangeBurst)
	if len(got) != 1 || got[0].Count != 50 || got[0].Signal.PID != 321 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestExtensionChangeBurstNeedsTheSameNewExtension(t *testing.T) {
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 80; i++ { // 80 distinct new extensions: a photo app renaming, not ransomware
		from := dirPath(0, fmt.Sprintf("img%d.raw", i))
		obs = append(obs, renameObs(5, faBase.Add(time.Duration(i)*50*time.Millisecond), from, dirPath(0, fmt.Sprintf("img%d.e%d", i, i))))
	}
	if got := ofType(feed(a, obs), domain.ExtensionChangeBurst); len(got) != 0 {
		t.Fatalf("findings = %+v", got)
	}
	// 49 renames to one extension is one short; same-extension renames do not count.
	b := newFA()
	obs = nil
	for i := 0; i < 49; i++ {
		from := dirPath(0, fmt.Sprintf("a%d.txt", i))
		obs = append(obs, renameObs(6, faBase.Add(time.Duration(i)*50*time.Millisecond), from, from+".enc"))
	}
	for i := 0; i < 100; i++ { // same extension kept: plain renames
		obs = append(obs, renameObs(6, faBase.Add(3*time.Second+time.Duration(i)*10*time.Millisecond), dirPath(1, "x.doc"), dirPath(1, "y.doc")))
	}
	if got := ofType(feed(b, obs), domain.ExtensionChangeBurst); len(got) != 0 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestRansomNoteSameNameInFiveFolders(t *testing.T) {
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 5; i++ {
		obs = append(obs, createObs(900, faBase.Add(time.Duration(i)*100*time.Millisecond), dirPath(i, "RECOVER-INFO.txt")))
	}
	got := ofType(feed(a, obs), domain.RansomNoteCreated)
	if len(got) != 1 || got[0].Folders != 5 || got[0].Signal.PID != 900 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestRansomNoteFourFoldersOrNonTextNameStaysQuiet(t *testing.T) {
	a := newFA()
	var obs []app.FileObservation
	for i := 0; i < 4; i++ {
		obs = append(obs, createObs(901, faBase.Add(time.Duration(i)*100*time.Millisecond), dirPath(i, "RECOVER-INFO.txt")))
	}
	for i := 0; i < 20; i++ { // same name everywhere but not a note-like file
		obs = append(obs, createObs(901, faBase.Add(time.Second+time.Duration(i)*10*time.Millisecond), dirPath(i, "index.js")))
	}
	if got := feed(a, obs); len(got) != 0 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestRansomNoteKnownPatternFiresOnFirstSighting(t *testing.T) {
	a := newFA()
	got := ofType(feed(a, []app.FileObservation{
		createObs(902, faBase, dirPath(0, "HOW_TO_DECRYPT_FILES.html")),
	}), domain.RansomNoteCreated)
	if len(got) != 1 {
		t.Fatalf("findings = %+v", got)
	}
	// A plain README created once is not a known ransom pattern.
	b := newFA()
	if got := feed(b, []app.FileObservation{createObs(903, faBase, dirPath(0, "README.txt"))}); len(got) != 0 {
		t.Fatalf("findings = %+v", got)
	}
}

func TestIgnoresObservationsWithoutPIDAndBoundsTrackedProcesses(t *testing.T) {
	cfg := app.DefaultFileActivityConfig()
	cfg.MaxPIDs = 8
	a := app.NewFileActivity(cfg)
	if got := a.Observe(writeObs(0, faBase, dirPath(0, "a"))); len(got) != 0 {
		t.Fatalf("pid 0 produced %+v", got)
	}
	for pid := uint32(1); pid <= 100; pid++ {
		a.Observe(writeObs(pid, faBase.Add(time.Duration(pid)*time.Millisecond), dirPath(0, "a")))
	}
	if n := a.Tracked(); n > 8 {
		t.Fatalf("tracking %d processes, cap 8", n)
	}
}

func TestDropProcessForgetsItsWindow(t *testing.T) {
	a := newFA()
	a.Observe(writeObs(42, faBase, dirPath(0, "a")))
	if a.Tracked() != 1 {
		t.Fatalf("tracked = %d", a.Tracked())
	}
	a.Forget(42)
	if a.Tracked() != 0 {
		t.Fatalf("tracked = %d after Forget", a.Tracked())
	}
}
