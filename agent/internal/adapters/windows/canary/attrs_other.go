//go:build !windows

package canary

// The agent only runs on Windows; these keep the package vettable and
// testable elsewhere.
func markHidden(string) error { return nil }

func fileID(string) uint64 { return 0 }
