//go:build windows

package canary

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

const (
	syncRootManagerKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager`
	oneDriveAccounts   = `Software\Microsoft\OneDrive\Accounts`
	// [NV] DriveFS stores the mount point under the user hive; verify on a
	// machine with Google Drive for desktop installed.
	driveFSShareKey = `Software\Google\DriveFS\Share`
)

// HostRoots detects cloud-synced roots on this host with read-only access:
// the Cloud Files API registrations, OneDrive accounts per profile, the
// OneDrive environment variables, Dropbox's info.json and Google Drive's
// mount point or default folders. Rescan on every call; the caller decides
// the cadence (5 minutes).
type HostRoots struct{}

// Roots implements RootDetector.
func (HostRoots) Roots() []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && !seen[normPath(p)] {
			seen[normPath(p)] = true
			out = append(out, p)
		}
	}
	for _, p := range envRoots(os.Getenv) {
		add(p)
	}
	for _, p := range cloudFilesRoots() {
		add(p)
	}
	for _, e := range profileEntries() {
		for _, p := range oneDriveRoots(e.SID) {
			add(p)
		}
		for _, p := range dropboxRoots(e.Path) {
			add(p)
		}
		for _, p := range googleDriveRoots(e.SID, e.Path) {
			add(p)
		}
	}
	return out
}

// cloudFilesRoots reads every provider registered with SyncRootManager; the
// value names under UserSyncRoots are SIDs and the data is the folder.
func cloudFilesRoots() []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, syncRootManagerKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	provs, _ := k.ReadSubKeyNames(-1)
	var out []string
	for _, p := range provs {
		uk, err := registry.OpenKey(k, p+`\UserSyncRoots`, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := uk.ReadValueNames(-1)
		for _, n := range names {
			if v, _, err := uk.GetStringValue(n); err == nil && v != "" {
				out = append(out, v)
			}
		}
		uk.Close()
	}
	return out
}

// oneDriveRoots reads UserFolder of each account in the user's loaded hive
// (HKU\<SID>); a profile that is not logged on has no loaded hive and is
// covered by SyncRootManager and the folder names instead.
func oneDriveRoots(sid string) []string {
	k, err := registry.OpenKey(registry.USERS, sid+`\`+oneDriveAccounts, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	accts, _ := k.ReadSubKeyNames(-1)
	var out []string
	for _, a := range accts {
		ak, err := registry.OpenKey(k, a, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if v, _, err := ak.GetStringValue("UserFolder"); err == nil && v != "" {
			out = append(out, v)
		}
		ak.Close()
	}
	return out
}

func dropboxRoots(profile string) []string {
	var out []string
	for _, rel := range []string{`AppData\Local\Dropbox\info.json`, `AppData\Roaming\Dropbox\info.json`} {
		if raw, err := os.ReadFile(filepath.Join(profile, rel)); err == nil {
			out = append(out, parseDropboxInfo(raw)...)
		}
	}
	return out
}

func googleDriveRoots(sid, profile string) []string {
	var out []string
	if k, err := registry.OpenKey(registry.USERS, sid+`\`+driveFSShareKey, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetStringValue("MountPoint"); err == nil && v != "" {
			out = append(out, v+`\`)
		}
		k.Close()
	}
	for _, name := range []string{"Google Drive", "My Drive"} { // mirror folders
		if st, err := os.Stat(filepath.Join(profile, name)); err == nil && st.IsDir() {
			out = append(out, filepath.Join(profile, name))
		}
	}
	return out
}
