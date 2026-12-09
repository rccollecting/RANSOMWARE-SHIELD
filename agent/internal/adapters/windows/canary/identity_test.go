package canary

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

func TestRotationNeverDeletesAReplacedFile(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	victim := rep.Placed[0]
	if err := os.WriteFile(victim, []byte("attacker or user data"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.clk.t = r.clk.t.Add(31 * 24 * time.Hour)
	if err := r.s.Maintain(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "attacker or user data" {
		t.Fatalf("replaced file was touched: %q %v", got, err)
	}
	r.clk.t = r.clk.t.Add(time.Minute)
	var sigs []domain.Signal
	for _, s := range r.s.Verify() {
		sigs = append(sigs, s)
	}
	if len(sigs) != 1 || sigs[0].Type != domain.CanaryModified {
		t.Errorf("replaced canary must surface as canary_modified, got %+v", sigs)
	}
}

func TestRetirementNeverDeletesAReplacedFile(t *testing.T) {
	roots := &fakeRoots{}
	r := newRig(t, func(c *Config) { c.Roots = roots })
	rep := r.deploy(t)
	var docsCanary string
	for _, p := range rep.Placed {
		if filepath.Dir(p) == r.docs {
			docsCanary = p
		}
	}
	if err := os.WriteFile(docsCanary, []byte("my real thesis"), 0o644); err != nil {
		t.Fatal(err)
	}
	roots.roots = []string{r.docs}
	if err := r.s.Maintain(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(docsCanary); err != nil || string(got) != "my real thesis" {
		t.Fatalf("replaced file was deleted or changed: %q %v", got, err)
	}
	for _, rec := range r.s.Records() {
		if samePath(rec.Path, docsCanary) && rec.Retired {
			t.Error("record of a replaced file must not be retired")
		}
	}
}

func TestRotationAndRetirementStillDeleteMatchingFiles(t *testing.T) {
	r := newRig(t, nil)
	rep := r.deploy(t)
	r.clk.t = r.clk.t.Add(31 * 24 * time.Hour)
	if err := r.s.Maintain(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rep.Placed[0]); !os.IsNotExist(err) {
		t.Errorf("matching canary should have been rotated away: %v", err)
	}
}
