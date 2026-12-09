//go:build windows

package app

const permissionChecksSupported = false

// checkSecretPermissions is a no-op on Windows: the control plane runs on Linux
// and POSIX modes do not apply.
func checkSecretPermissions(string) error { return nil }
