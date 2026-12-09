//go:build windows

package vss

import (
	"bytes"
	"context"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// CountShadowCopies reads Win32_ShadowCopy through CIM, read-only. It needs
// no CGO and does not touch any shadow copy.
func CountShadowCopies(ctx context.Context) (int, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"@(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction Stop).Count")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var b bytes.Buffer
	cmd.Stdout = &b
	if err := cmd.Run(); err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(b.String()))
}
