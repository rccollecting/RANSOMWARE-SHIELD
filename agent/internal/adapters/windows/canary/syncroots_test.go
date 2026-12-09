package canary

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type fakeRoots struct{ roots []string }

func (f *fakeRoots) Roots() []string { return f.roots }

// removeSpy checks that a deliberate retirement is already recorded in the
// state when the file is deleted (1.23b.5).
type removeSpy struct {
	OSFS
	state   memState
	retired map[string]bool
}

func (r *removeSpy) Remove(path string) error {
	var recs []Record
	if raw, ok := r.state[stateKey]; ok {
		_ = json.Unmarshal(raw, &recs)
	}
	for _, rec := range recs {
		if samePath(rec.Path, path) && rec.Retired {
			r.retired[normPath(path)] = true
		}
	}
	return r.OSFS.Remove(path)
}

func TestDeployOmitsSyncedFoldersFallsBackToProfileRootAndReports(t *testing.T) {
	roots := &fakeRoots{}
	r := newRig(t, func(c *Config) {
		prof := filepath.Dir(c.Resolver.(fakeResolver)["{USER_DOCUMENTS}"][0].Path)
		roots.roots = []string{filepath.Join(prof, "Documents"), filepath.Join(prof, "Desktop")}
		c.Roots = roots
	})
	rep := r.deploy(t)
	prof := filepath.Dir(r.docs)
	if len(rep.Placed) != 1 || filepath.Dir(rep.Placed[0]) != prof {
		t.Fatalf("want exactly one canary in the profile root %s, got %v", prof, rep.Placed)
	}
	for _, d := range []string{r.docs, r.desk} {
		if entries, _ := os.ReadDir(d); len(entries) != 0 {
			t.Errorf("synced folder %s received a canary", d)
		}
	}
	got := r.s.SkippedLocations()
	if len(got) != 2 || got[0].Reason != ReasonSynced || got[1].Reason != ReasonSynced {
		t.Fatalf("skipped = %+v", got)
	}
	if !reflect.DeepEqual([]string{got[0].Path, got[1].Path}, []string{r.docs, r.desk}) {
		t.Errorf("skipped paths = %v", got)
	}
}

func TestDeployNothingWhenProfileRootIsSyncedToo(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.Roots = &fakeRoots{roots: []string{filepath.Dir(c.Resolver.(fakeResolver)["{USER_DOCUMENTS}"][0].Path)}}
	})
	rep := r.deploy(t)
	if len(rep.Placed) != 0 || len(r.s.SkippedLocations()) != 2 {
		t.Errorf("placed=%v skipped=%+v", rep.Placed, r.s.SkippedLocations())
	}
}

func TestFolderThatStartsSyncingLosesItsCanaryWithoutSignal(t *testing.T) {
	roots := &fakeRoots{}
	spy := &removeSpy{retired: map[string]bool{}}
	r := newRig(t, func(c *Config) {
		c.Roots = roots
		spy.state = c.State.(memState)
		c.FS = spy
	})
	rep := r.deploy(t)
	if len(rep.Placed) != 2 {
		t.Fatalf("placed = %v", rep.Placed)
	}
	var docsCanary string
	for _, p := range rep.Placed {
		if filepath.Dir(p) == r.docs {
			docsCanary = p
		}
	}
	roots.roots = []string{r.docs} // user turns on sync for Documents
	if err := r.s.Maintain(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(docsCanary); !os.IsNotExist(err) {
		t.Errorf("canary in the newly synced folder still exists: %v", err)
	}
	if !spy.retired[normPath(docsCanary)] {
		t.Error("retirement was not persisted before the file was deleted")
	}
	r.clk.t = r.clk.t.Add(time.Minute)
	if _, ok := r.s.Handle(FileEvent{Op: OpDelete, PID: 999, Path: docsCanary, At: r.clk.t}); ok {
		t.Error("deliberate retirement must not signal")
	}
	if sigs := r.s.Verify(); len(sigs) != 0 {
		t.Errorf("verify signalled after retirement: %+v", sigs)
	}
	// Desktop keeps its canary; Documents falls back to the profile root.
	if entries, _ := os.ReadDir(r.desk); len(entries) != 1 {
		t.Errorf("desktop canary must survive, got %d entries", len(entries))
	}
	if entries, _ := os.ReadDir(filepath.Dir(r.docs)); len(entries) != 3 { // Documents, Desktop, fallback canary
		t.Errorf("profile root should hold the fallback canary, got %d entries", len(entries))
	}
	if got := r.s.SkippedLocations(); len(got) != 1 || got[0].Path != r.docs {
		t.Errorf("skipped after retirement = %+v", got)
	}
}

func TestCanaryReturnsWhenSyncStops(t *testing.T) {
	roots := &fakeRoots{}
	r := newRig(t, func(c *Config) { c.Roots = roots })
	roots.roots = []string{r.docs}
	_ = r.deploy(t)
	if entries, _ := os.ReadDir(r.docs); len(entries) != 0 {
		t.Fatal("precondition: docs must start empty")
	}
	roots.roots = nil
	if err := r.s.Maintain(); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(r.docs); len(entries) != 1 {
		t.Errorf("canary did not return once sync stopped: %d entries", len(entries))
	}
}

func TestParseDropboxInfoAndOneDriveEnv(t *testing.T) {
	info := `{"personal":{"path":"C:\\Users\\a\\Dropbox","host":1},"business":{"path":"D:\\Dropbox (Work)"}}`
	got := parseDropboxInfo([]byte(info))
	if !reflect.DeepEqual(got, []string{`C:\Users\a\Dropbox`, `D:\Dropbox (Work)`}) {
		t.Errorf("dropbox roots = %v", got)
	}
	if len(parseDropboxInfo([]byte("not json"))) != 0 {
		t.Error("garbage must yield no roots")
	}
	env := map[string]string{"OneDrive": `C:\Users\a\OneDrive`, "OneDriveCommercial": `C:\Users\a\OneDrive - Contoso`, "Other": "x"}
	roots := envRoots(func(k string) string { return env[k] })
	if !reflect.DeepEqual(roots, []string{`C:\Users\a\OneDrive`, `C:\Users\a\OneDrive - Contoso`}) {
		t.Errorf("env roots = %v", roots)
	}
}
