//go:build windows && integration

package enrich

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

func TestVerifySignerReal(t *testing.T) {
	sys := os.Getenv("SystemRoot")
	cases := []struct {
		path       string
		wantSigned bool
		wantCN     string
	}{
		// Firmados por catálogo en Windows Server 2022.
		{sys + `\System32\notepad.exe`, true, "CN=Microsoft Windows"},
		{sys + `\System32\cmd.exe`, true, "CN=Microsoft Windows"},
		// Firma embebida.
		{sys + `\System32\ntoskrnl.exe`, true, "CN=Microsoft Windows"},
	}
	for _, c := range cases {
		info, err := VerifySigner(c.path)
		t.Logf("%s -> verified=%v subject=%q err=%v", c.path, info.Verified, info.Subject, err)
		if c.wantSigned && (!info.Verified || !strings.HasPrefix(info.Subject, c.wantCN)) {
			t.Errorf("%s: quiero firmado por %q", c.path, c.wantCN)
		}
	}
	// El binario del test no está firmado.
	exe, _ := os.Executable()
	info, err := VerifySigner(exe)
	if info.Verified || err == nil {
		t.Errorf("binario sin firma reportado como firmado: %+v err=%v", info, err)
	}
}

func TestEnrichLiveProcess(t *testing.T) {
	c := NewWindows(Config{Timeout: 5 * time.Second})
	defer c.Close()
	start := time.Now()
	n := c.PrimeRunning()
	if n == 0 {
		t.Fatal("no encoló procesos vivos")
	}
	cmd := exec.Command(os.Getenv("SystemRoot")+`\System32\ping.exe`, "-n", "3", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Wait()
	pid := uint32(cmd.Process.Pid)
	c.Prime(pid, "")
	s := shieldv1.Signal{PID: pid}
	c.Enrich(context.Background(), &s)
	t.Logf("procesos vivos encolados=%d en %v; señal=%+v", n, time.Since(start), s)
	if !strings.EqualFold(s.Image, os.Getenv("SystemRoot")+`\System32\PING.EXE`) || len(s.ImageSHA256) != 64 || !strings.HasPrefix(s.Signer, "CN=Microsoft Windows") {
		t.Fatalf("señal mal enriquecida: %+v", s)
	}
	if pid2 := FindPIDByImage(s.Image); pid2 != pid && pid2 != 0 {
		t.Fatalf("FindPIDByImage = %d, quiero %d", pid2, pid)
	}
}
