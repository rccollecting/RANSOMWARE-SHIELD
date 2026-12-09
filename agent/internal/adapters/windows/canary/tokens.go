package canary

import (
	"path/filepath"
	"strconv"
	"strings"
)

// HostInfo is the host facts the policy location tokens are resolved from.
// Gathering them is Windows specific (resolver_windows.go); the mapping is
// pure so it is testable with fakes.
type HostInfo struct {
	Profiles   []string // local user profile directories
	Public     string   // C:\Users\Public
	FixedRoots []string // roots of fixed, non-system drives
	Shares     []string // local paths of the disk shares this host serves
}

// profileFolders maps the per-profile tokens to the folder under the profile.
var profileFolders = map[string]string{
	"{USER_DOCUMENTS}": "Documents",
	"{USER_DESKTOP}":   "Desktop",
	"{USER_PICTURES}":  "Pictures",
}

// Expand returns the locations of one token on this host; an unknown token or
// one with nothing to resolve to yields nil.
func (h HostInfo) Expand(token string) []Location {
	var out []Location
	if folder, ok := profileFolders[token]; ok {
		for _, p := range h.Profiles {
			out = append(out, Location{Token: token, Path: filepath.Join(p, folder), ProfileRoot: p})
		}
		return out
	}
	switch token {
	case "{PUBLIC_DOCUMENTS}":
		if h.Public != "" {
			out = append(out, Location{Token: token, Path: filepath.Join(h.Public, "Documents")})
		}
	case "{FIXED_DRIVE_ROOTS}":
		for _, r := range h.FixedRoots {
			out = append(out, Location{Token: token, Path: r})
		}
	case "{SMB_SHARES}":
		for _, s := range h.Shares {
			out = append(out, Location{Token: token, Path: s})
		}
	}
	return out
}

// Resolve makes HostInfo a Resolver.
func (h HostInfo) Resolve(token string) ([]Location, error) { return h.Expand(token), nil }

// parseSharePath reads one LanmanServer share value (REG_MULTI_SZ lines such
// as "Path=D:\Data", "Type=0") and returns the path of a plain disk share.
// Special (admin) shares, printers and IPC are ignored.
func parseSharePath(lines []string) (string, bool) {
	var path string
	typ := -1
	for _, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "path":
			path = v
		case "type":
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				typ = int(n & 0xFF)
				if n&0x80000000 != 0 {
					typ = -1
				}
			}
		}
	}
	if path == "" || typ != 0 {
		return "", false
	}
	return path, true
}
