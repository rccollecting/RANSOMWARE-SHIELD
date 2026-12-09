//go:build windows

package vss

import (
	"bytes"
	"context"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// CountShadowCopies reads Win32_ShadowCopy through CIM, read-only. It needs
// no CGO and does not touch any shadow copy.
func CountShadowCopies(ctx context.Context) (int, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, PowerShellPath(dir), "-NoProfile", "-NonInteractive", "-Command",
		"@(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop).Count")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var b bytes.Buffer
	cmd.Stdout = &b
	if err := cmd.Run(); err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(b.String()))
}
