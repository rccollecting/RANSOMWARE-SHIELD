//go:build windows && integration

package filemon

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/etw"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Simula el patrón de un cifrador con archivos propios del test (en
// TempDir; se saca la exclusión de Temp solo para este test): otro proceso
// escribe y renombra 240 archivos en 6 carpetas y deja una nota por carpeta.
func TestFilemonDetectsEncryptorPattern(t *testing.T) {
	cfg := DefaultConfig()
	var anywhere []string
	for _, x := range cfg.ExcludeAnywhere {
		if !strings.Contains(x, `\temp\`) {
			anywhere = append(anywhere, x)
		}
	}
	cfg.ExcludeAnywhere = anywhere
	hub := etw.NewHub(etw.HubConfig{SessionName: "RansomwareShield-IT-Filemon", OwnPID: uint32(os.Getpid())})
	s := New(hub, cfg, nil)
	out := make(chan shieldv1.Signal, 64)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() { hub.Run(ctx, make(chan shieldv1.Signal, 4)); done <- struct{}{} }()
	go func() { s.Run(ctx, out); done <- struct{}{} }()
	defer func() { cancel(); hub.Close(); <-done; <-done }()
	for deadline := time.Now().Add(15 * time.Second); !hub.Healthy(); {
		if time.Now().After(deadline) {
			t.Fatal("sesión ETW no arrancó")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)

	dir := t.TempDir()
	note := "README" + "_DECRYPT.txt"
	script := fmt.Sprintf(`$d='%s'; foreach ($i in 1..6) { $f=Join-Path $d "carpeta$i"; New-Item -ItemType Directory $f | Out-Null; foreach ($j in 1..40) { $p=Join-Path $f "doc$j.txt"; [IO.File]::WriteAllText($p,'x'*256); [IO.File]::Move($p, "$p.ransim") }; [IO.File]::WriteAllText((Join-Path $f '%s'), 'nota') }`, dir, note)
	c := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	pid := uint32(c.Process.Pid)
	want := map[shieldv1.SignalType]bool{
		shieldv1.SigMassFileModification: false,
		shieldv1.SigExtensionChangeBurst: false,
		shieldv1.SigRansomNoteCreated:    false,
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case sig := <-out:
			t.Logf("%s pid=%d path=%s %v", sig.Type, sig.PID, sig.Path, sig.Detail)
			if sig.PID != pid {
				t.Fatalf("PID %d, quiero %d", sig.PID, pid)
			}
			want[sig.Type] = true
			all := true
			for _, ok := range want {
				all = all && ok
			}
			if all {
				return
			}
		case <-deadline:
			t.Fatalf("señales: %v", want)
		}
	}
}
