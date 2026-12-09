//go:build windows

package canary

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ransomware-shield/agent/internal/adapters/windows/etw"
)

const (
	profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	sharesKey      = `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`
	driveFixed     = 3
	domainSIDStart = "S-1-5-21-" // local and domain user accounts, not service profiles
)

// LoadHost gathers the facts the policy tokens resolve against. Everything is
// read-only: the profile list and shares from the registry, drives from
// GetLogicalDrives.
func LoadHost() HostInfo {
	h := HostInfo{Public: os.Getenv("PUBLIC")}
	h.Profiles = localProfiles()
	h.FixedRoots = fixedRoots(os.Getenv("SystemDrive"))
	h.Shares = diskShares()
	return h
}

// FromETW converts a Kernel-File event, translating the NT device path to a
// drive letter path with vm.
func FromETW(ev etw.FileEvent, vm etw.VolumeMap) (FileEvent, bool) {
	out := FileEvent{PID: ev.PID, At: ev.At, Path: vm.ToDOS(ev.Path), OldPath: vm.ToDOS(ev.OldPath)}
	switch ev.Op {
	case etw.FileCreate:
		out.Op = OpCreate
	case etw.FileWrite:
		out.Op = OpWrite
	case etw.FileRename:
		out.Op = OpRename
	case etw.FileDelete:
		out.Op = OpDelete
	default:
		return FileEvent{}, false
	}
	return out, true
}

// SystemDirs lists the directories a canary must never enter.
func SystemDirs() []string {
	var out []string
	for _, k := range []string{"SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"} {
		if v := os.Getenv(k); v != "" {
			out = append(out, v)
		}
	}
	return out
}

type profileEntry struct{ SID, Path string }

func localProfiles() []string {
	var out []string
	for _, e := range profileEntries() {
		out = append(out, e.Path)
	}
	return out
}

// profileEntries lists the local user profiles that exist on disk.
func profileEntries() []profileEntry {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	sids, _ := k.ReadSubKeyNames(-1)
	var out []profileEntry
	for _, sid := range sids {
		if !strings.HasPrefix(sid, domainSIDStart) {
			continue
		}
		sk, err := registry.OpenKey(k, sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		p, _, err := sk.GetStringValue("ProfileImagePath")
		sk.Close()
		if err != nil {
			continue
		}
		if exp, err := registry.ExpandString(p); err == nil {
			p = exp
		}
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			out = append(out, profileEntry{SID: sid, Path: p})
		}
	}
	return out
}

func fixedRoots(systemDrive string) []string {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		if strings.EqualFold(strings.TrimRight(root, `\`), systemDrive) {
			continue
		}
		p, err := windows.UTF16PtrFromString(root)
		if err == nil && windows.GetDriveType(p) == driveFixed {
			out = append(out, root)
		}
	}
	return out
}

func diskShares() []string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, sharesKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	var out []string
	for _, n := range names {
		lines, _, err := k.GetStringsValue(n)
		if err != nil {
			continue
		}
		if p, ok := parseSharePath(lines); ok {
			out = append(out, p)
		}
	}
	return out
}
