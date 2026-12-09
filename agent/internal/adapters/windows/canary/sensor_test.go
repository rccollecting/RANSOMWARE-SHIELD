package canary

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

type fakeResolver map[string][]Location

func (f fakeResolver) Resolve(token string) ([]Location, error) { return f[token], nil }

type memState map[string][]byte

func (m memState) PutState(k string, v []byte) error { m[k] = v; return nil }
func (m memState) State(k string) ([]byte, bool, error) {
	v, ok := m[k]
	return v, ok, nil
}

type allowPIDs map[uint32]bool

func (a allowPIDs) AllowedPID(pid uint32) bool { return a[pid] }

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type rig struct {
	s     *Sensor
	clk   *clock
	root  string
	docs  string
	desk  string
	state memState
}

func newRig(t *testing.T, mutate func(*Config)) *rig {
	t.Helper()
	root := t.TempDir()
	prof := filepath.Join(root, "u1")
	docs, desk := filepath.Join(prof, "Documents"), filepath.Join(prof, "Desktop")
	for _, d := range []string{docs, desk} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	clk := &clock{t: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)}
	st := memState{}
	cfg := Config{
		Tokens: []string{"{USER_DOCUMENTS}", "{USER_DESKTOP}", "{SMB_SHARES}"},
		Resolver: fakeResolver{
			"{USER_DOCUMENTS}": {{Token: "{USER_DOCUMENTS}", Path: docs, ProfileRoot: prof}},
			"{USER_DESKTOP}":   {{Token: "{USER_DESKTOP}", Path: desk, ProfileRoot: prof}},
		},
		FS:    OSFS{},
		State: st,
		Allow: allowPIDs{100: true},
		Now:   clk.now,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	return &rig{s: New(cfg), clk: clk, root: root, docs: docs, desk: desk, state: st}
}

// deploy runs Deploy and lets the mute window around the agent's own writes pass.
func (r *rig) deploy(t *testing.T) Report {
	t.Helper()
	rep, err := r.s.Deploy()
	if err != nil {
		t.Fatal(err)
	}
	r.clk.t = r.clk.t.Add(time.Minute)
	return rep
}

func TestDeployPlacesPlausibleCanaryPerLocation(t *testing.T) {
	r := newRig(t, nil)
	rep, err := r.s.Deploy()
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Placed) != 2 {
		t.Fatalf("placed = %v, want 2", rep.Placed)
	}
	for _, p := range rep.Placed {
		base := filepath.Base(p)
		if !strings.HasPrefix(base, "!000_") {
			t.Errorf("name %q does not sort first", base)
		}
		ext := strings.ToLower(filepath.Ext(base))
		if ext != ".docx" && ext != ".xlsx" && ext != ".pdf" {
			t.Errorf("unexpected extension %q", ext)
		}
		fi, err := os.Stat(p)
		if err != nil || fi.Size() < 4096 {
			t.Errorf("canary %s missing or tiny: %v size=%v", p, err, fi)
		}
	}
	recs := r.s.Records()
	if len(recs) != 2 || recs[0].Hash == "" || recs[0].Size == 0 {
		t.Errorf("records not captured: %+v", recs)
	}
	if len(r.state) == 0 {
		t.Error("registry was not persisted")
	}
}

func TestDeployReportsUnresolvedTokenAndKeepsGoing(t *testing.T) {
	r := newRig(t, nil)
	rep, err := r.s.Deploy()
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Unresolved) != 1 || rep.Unresolved[0] != "{SMB_SHARES}" {
		t.Errorf("unresolved = %v, want [{SMB_SHARES}]", rep.Unresolved)
	}
	if len(rep.Placed) == 0 {
		t.Error("an unresolved token must not stop other locations")
	}
}

func TestDeployNeverOverwritesExistingUserFile(t *testing.T) {
	r := newRig(t, nil)
	victim := filepath.Join(r.docs, candidateName(0, 0))
	if err := os.WriteFile(victim, []byte("my thesis"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := r.s.Deploy()
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(victim)
	if string(got) != "my thesis" {
		t.Fatalf("existing file was overwritten: %q", got)
	}
	n := 0
	for _, p := range rep.Placed {
		if filepath.Dir(p) == r.docs {
			n++
			if p == victim {
				t.Error("canary placed on the user's file")
			}
		}
	}
	if n != 1 {
		t.Errorf("want one canary in docs under another name, got %d", n)
	}
}

func TestDeploySkipsSystemDirectories(t *testing.T) {
	r := newRig(t, func(c *Config) {
		c.SystemDirs = []string{filepath.Join(filepath.Dir(c.Resolver.(fakeResolver)["{USER_DESKTOP}"][0].Path))}
	})
	rep, err := r.s.Deploy()
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Placed) != 0 || len(rep.Skipped) != 2 || rep.Skipped[0].Reason != ReasonSystemDir {
		t.Errorf("placed=%v skipped=%+v", rep.Placed, rep.Skipped)
	}
}

func TestHandleSignalsOnWriteRenameDeleteByDisallowedProcess(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	c := rep.Placed[0]
	at := r.clk.t
	cases := []struct {
		name string
		ev   FileEvent
		want bool
	}{
		{"write by unknown", FileEvent{Op: OpWrite, PID: 999, Path: c, At: at}, true},
		{"delete by unknown", FileEvent{Op: OpDelete, PID: 999, Path: c, At: at}, true},
		{"rename away by unknown", FileEvent{Op: OpRename, PID: 999, OldPath: c, Path: c + ".locked", At: at}, true},
		{"path case differs", FileEvent{Op: OpWrite, PID: 999, Path: strings.ToUpper(c), At: at}, true},
		{"write by allowlisted", FileEvent{Op: OpWrite, PID: 100, Path: c, At: at}, false},
		{"open/create only", FileEvent{Op: OpCreate, PID: 999, Path: c, At: at}, false},
		{"other file", FileEvent{Op: OpWrite, PID: 999, Path: filepath.Join(r.docs, "notes.txt"), At: at}, false},
	}
	for _, tc := range cases {
		sig, ok := r.s.Handle(tc.ev)
		if ok != tc.want {
			t.Errorf("%s: ok=%v want %v", tc.name, ok, tc.want)
		}
		if ok && (sig.Type != domain.CanaryModified || sig.PID != 999 || !sig.At.Equal(at)) {
			t.Errorf("%s: bad signal %+v", tc.name, sig)
		}
	}
}

func TestHandleMatchesByFileIDWhenPathDiffers(t *testing.T) {
	r := newRig(t, nil)
	_ = r.deploy(t)
	rec := r.s.Records()[0]
	if rec.FileID == 0 {
		t.Skip("file ids unavailable on this platform")
	}
	sig, ok := r.s.Handle(FileEvent{Op: OpWrite, PID: 7, Path: filepath.Join(r.root, "elsewhere", "hardlink.docx"), FileID: rec.FileID, At: r.clk.t})
	if !ok || sig.Type != domain.CanaryModified {
		t.Errorf("file id match failed: %+v %v", sig, ok)
	}
	if _, ok := r.s.Handle(FileEvent{Op: OpWrite, PID: 7, Path: filepath.Join(r.root, "x.docx"), FileID: rec.FileID + 12345, At: r.clk.t}); ok {
		t.Error("a different file id must not match")
	}
}

func TestVerifyDetectsContentChangeAndDeletion(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	if sigs := r.s.Verify(); len(sigs) != 0 {
		t.Fatalf("clean canaries signalled: %+v", sigs)
	}
	if err := os.WriteFile(rep.Placed[0], []byte("encrypted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(rep.Placed[1]); err != nil {
		t.Fatal(err)
	}
	sigs := r.s.Verify()
	if len(sigs) != 2 || sigs[0].Type != domain.CanaryModified || sigs[0].PID != 0 {
		t.Errorf("verify signals = %+v", sigs)
	}
}

func TestMaintainRecreatesDeletedCanary(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	gone := rep.Placed[0]
	_ = os.Remove(gone)
	if err := r.s.Maintain(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(gone); err != nil {
		t.Errorf("canary not recreated: %v", err)
	}
}

func TestMaintainRotatesAfter30DaysWithoutSignal(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	old := rep.Placed[0]
	r.clk.t = r.clk.t.Add(31 * 24 * time.Hour)
	if err := r.s.Maintain(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("old canary still present: %v", err)
	}
	if len(r.s.Records()) != 2 {
		t.Fatalf("records = %d, want 2", len(r.s.Records()))
	}
	if _, ok := r.s.Handle(FileEvent{Op: OpDelete, PID: 999, Path: old, At: r.clk.t}); ok {
		t.Error("own rotation delete must not signal")
	}
	if sigs := r.s.Verify(); len(sigs) != 0 {
		t.Errorf("verify after rotation signalled: %+v", sigs)
	}
}
