package vss_test

import (
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/vss"
)

func TestPowerShellPathIsAbsoluteUnderSystemDir(t *testing.T) {
	got := vss.PowerShellPath(`C:\Windows\System32`)
	want := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestDefaultIntervalAvoidsFrequentSpawns(t *testing.T) {
	if vss.DefaultInterval < time.Minute {
		t.Fatalf("default interval %v must be >= 60s", vss.DefaultInterval)
	}
	if vss.ProbeTimeout != 10*time.Second {
		t.Fatalf("probe timeout %v", vss.ProbeTimeout)
	}
}
