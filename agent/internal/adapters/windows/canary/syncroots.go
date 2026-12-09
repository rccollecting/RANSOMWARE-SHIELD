package canary

import (
	"encoding/json"
	"sort"
)

// RootDetector reports directories a cloud client keeps in sync (OneDrive,
// Google Drive, Dropbox). A canary there could be hydrated or touched by the
// sync client (false Critical) and replicated to other machines, so none is
// ever placed inside such a root.
type RootDetector interface {
	Roots() []string
}

// SkippedLocations returns the locations the last pass left without a
// canary, for the heartbeat field canary_locations_skipped.
func (s *Sensor) SkippedLocations() []Skipped {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Skipped(nil), s.skipped...)
}

func (s *Sensor) syncRoots() []string {
	if s.cfg.Roots == nil {
		return nil
	}
	return s.cfg.Roots.Roots()
}

// retireSynced removes the canaries that now sit inside a sync root. Each
// retirement is saved as such before the file is deleted, so the deletion is
// never mistaken for tampering by Handle, Verify or a restart in between.
func (s *Sensor) retireSynced(roots []string) {
	var doomed []int
	for i := range s.recs {
		r := &s.recs[i]
		if !r.Retired && !hasPrefixPath(r.Path, roots) {
			continue
		}
		// Only a file that is still the recorded canary is retired; a
		// replaced one may be user data and stays monitored.
		if id, err := s.cfg.FS.Identity(r.Path); err == nil && !r.matches(id) {
			r.Retired = false
			continue
		}
		r.Retired = true
		doomed = append(doomed, i)
	}
	if len(doomed) == 0 {
		return
	}
	_ = s.saveLocked() // the retirement is durable before any file goes
	for _, i := range doomed {
		if !s.removeIfMatches(s.recs[i]) {
			s.recs[i].Retired = false // changed or undeletable since the check
		}
	}
	kept := s.recs[:0]
	for _, r := range s.recs {
		if !r.Retired {
			kept = append(kept, r)
		}
	}
	s.recs = kept
}

// parseDropboxInfo extracts the account folders from Dropbox's info.json.
func parseDropboxInfo(raw []byte) []string {
	var accounts map[string]struct {
		Path string `json:"path"`
	}
	if json.Unmarshal(raw, &accounts) != nil {
		return nil
	}
	var out []string
	for _, a := range accounts {
		if a.Path != "" {
			out = append(out, a.Path)
		}
	}
	sort.Strings(out)
	return out
}

// envRoots reads the OneDrive environment variables.
func envRoots(getenv func(string) string) []string {
	var out []string
	for _, k := range []string{"OneDrive", "OneDriveCommercial", "OneDriveConsumer"} {
		if v := getenv(k); v != "" {
			out = append(out, v)
		}
	}
	return out
}
