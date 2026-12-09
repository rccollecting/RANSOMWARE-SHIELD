//go:build !windows

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const permissionChecksSupported = true

// checkSecretPermissions requires the file to be 0400/0600 (no group or other
// access) and owned by the current user, and its directory not writable by
// group or others. Errors name the file or directory, never contents.
func checkSecretPermissions(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("cannot stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible by group or others (mode %04o): use 0400 or 0600", path, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not owned by the process user", path)
	}
	dir := filepath.Dir(path)
	dinfo, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("cannot stat directory %s: %w", dir, err)
	}
	if dinfo.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("secrets directory %s is writable by group or others (mode %04o)", dir, dinfo.Mode().Perm())
	}
	return nil
}
