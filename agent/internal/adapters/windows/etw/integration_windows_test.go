//go:build windows && integration

package etw

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

func longPathOf(t *testing.T, p string) string {
	pp, _ := windows.UTF16PtrFromString(p)
	buf := make([]uint16, 1024)
	n, err := windows.GetLongPathName(pp, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	return windows.UTF16ToString(buf[:n])
}

func startHub(t *testing.T, cfg HubConfig) (*Hub, <-chan FileEvent, <-chan ProcessEvent, chan shieldv1.Signal, func()) {
	t.Helper()
	h := NewHub(cfg)
	files := h.SubscribeFiles(65536)
	procs := h.SubscribeProcesses(4096)
	out := make(chan shieldv1.Signal, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx, out); close(done) }()
	deadline := time.Now().Add(15 * time.Second)
	for !h.Healthy() {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("la sesión no arrancó: %s", h.Status())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return h, files, procs, out, func() {
		cancel()
		h.Close()
		<-done
		if _, err := QuerySession(cfg.SessionName); err == nil {
			t.Errorf("la sesión %s quedó viva", cfg.SessionName)
		}
	}
}

func TestHubSeesFileWriteWithPID(t *testing.T) {
	h, files, _, _, stop := startHub(t, HubConfig{SessionName: "RansomwareShield-IT-Files"})
	defer stop()
	dir := longPathOf(t, t.TempDir())
	p := filepath.Join(dir, "etw-prueba.txt")
	time.Sleep(200 * time.Millisecond)
	if err := os.WriteFile(p, []byte("hola"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte(" mundo"))
	f.Close()
	if err := os.Rename(p, p+".locked"); err != nil {
		t.Fatal(err)
	}
	os.Remove(p + ".locked")
	devs := LoadDeviceMap()
	want := map[FileOp]bool{OpCreateNew: false, OpWrite: false, OpRename: false, OpDelete: false}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev := <-files:
			if uint32(os.Getpid()) != ev.PID {
				continue
			}
			dos := devs.ToDOS(ev.Path)
			if !strings.HasPrefix(strings.ToLower(dos), strings.ToLower(dir)) {
				continue
			}
			t.Logf("%s pid=%d %s -> %s", ev.Op, ev.PID, dos, devs.ToDOS(ev.NewPath))
			want[ev.Op] = true
			all := true
			for _, ok := range want {
				all = all && ok
			}
			if all {
				d, r := h.Stats()
				t.Logf("descartados=%d reinicios=%d sistema=%v", d, r, h.SystemLoggerActive())
				return
			}
		case <-deadline:
			t.Fatalf("faltan operaciones: %v", want)
		}
	}
}

func TestHubProcessEventsShortLived(t *testing.T) {
	_, _, procs, _, stop := startHub(t, HubConfig{SessionName: "RansomwareShield-IT-Procs", SystemLogger: true})
	defer stop()
	time.Sleep(200 * time.Millisecond)
	marker := fmt.Sprintf("marca-%d", time.Now().UnixNano())
	c := exec.Command(os.Getenv("ComSpec"), "/d", "/c", "rem", marker)
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	pid := uint32(c.Process.Pid)
	seen := map[string]bool{}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case ev := <-procs:
			if ev.PID != pid || !ev.Start {
				continue
			}
			t.Logf("%s: pid=%d ppid=%d image=%s cmd=%q", ev.Source, ev.PID, ev.PPID, ev.Image, ev.CmdLine)
			if ev.PPID != uint32(os.Getpid()) {
				t.Errorf("%s: ppid=%d, quiero %d", ev.Source, ev.PPID, os.Getpid())
			}
			if ev.Source == "kernel-mof" && !strings.Contains(ev.CmdLine, marker) {
				t.Errorf("MOF sin línea de comandos: %q", ev.CmdLine)
			}
			seen[ev.Source] = true
			if seen["kernel-process"] && seen["kernel-mof"] {
				return
			}
		case <-deadline:
			t.Fatalf("eventos vistos: %v", seen)
		}
	}
}

func TestHubRecreatesKilledSession(t *testing.T) {
	name := "RansomwareShield-IT-Tamper"
	h, _, _, out, stop := startHub(t, HubConfig{SessionName: name, HealthEvery: 300 * time.Millisecond})
	defer stop()
	if err := StopSession(name); err != nil {
		t.Fatal(err)
	}
	select {
	case sig := <-out:
		if sig.Type != shieldv1.SigAgentTamper || sig.Detail["sensor"] != "etw" {
			t.Fatalf("señal = %+v", sig)
		}
		t.Logf("agent_tamper: %v", sig.Detail)
	case <-time.After(10 * time.Second):
		t.Fatal("no llegó agent_tamper")
	}
	deadline := time.Now().Add(10 * time.Second)
	for !h.Healthy() {
		if time.Now().After(deadline) {
			t.Fatalf("no se recreó: %s", h.Status())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := QuerySession(name); err != nil {
		t.Fatalf("la sesión no está: %v", err)
	}
	if _, r := h.Stats(); r != 1 {
		t.Fatalf("reinicios = %d", r)
	}
	t.Logf("status tras recrear: %s", h.Status())
}

// TestHubCPU mide el CPU del consumidor ETW (este proceso) mientras otro
// proceso genera actividad de archivos.
func TestHubCPU(t *testing.T) {
	h, files, procs, _, stop := startHub(t, HubConfig{SessionName: "RansomwareShield-IT-CPU", SystemLogger: true})
	defer stop()
	go func() {
		for range files {
		}
	}()
	go func() {
		for range procs {
		}
	}()
	cpuNow := func() time.Duration {
		var c, e, k, u windows.Filetime
		windows.GetProcessTimes(windows.CurrentProcess(), &c, &e, &k, &u)
		// Son duraciones en unidades de 100 ns (no fechas).
		return time.Duration((uint64(k.HighDateTime)<<32|uint64(k.LowDateTime))+(uint64(u.HighDateTime)<<32|uint64(u.LowDateTime))) * 100
	}
	pct := func(cpu, wall time.Duration) float64 {
		return 100 * float64(cpu) / float64(wall) / float64(runtime.NumCPU())
	}
	c0, w0 := cpuNow(), time.Now()
	time.Sleep(10 * time.Second)
	idleCPU, idleWall := cpuNow()-c0, time.Since(w0)
	idle := pct(idleCPU, idleWall)
	t.Logf("reposo: %.3f%% del equipo (%v de CPU en %v, %d CPUs)", idle, idleCPU, idleWall.Round(time.Second), runtime.NumCPU())

	// Carga: otro proceso crea, escribe, renombra y borra 2000 archivos.
	dir := t.TempDir()
	script := fmt.Sprintf(`$d='%s'; 1..2000 | ForEach-Object { $p=Join-Path $d "f$_.txt"; [IO.File]::WriteAllText($p,'x'*512); [IO.File]::Move($p, "$p.enc"); [IO.File]::Delete("$p.enc") }`, dir)
	c := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	c0, w0 = cpuNow(), time.Now()
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond) // flush de ETW
	loadCPU, loadWall := cpuNow()-c0, time.Since(w0)
	d, _ := h.Stats()
	t.Logf("carga (2000 x crear+escribir+renombrar+borrar en %v): %.3f%% del equipo (%v de CPU), descartados=%d",
		loadWall.Round(100*time.Millisecond), pct(loadCPU, loadWall), loadCPU, d)
	if idle > 2 {
		t.Errorf("CPU en reposo %.2f%% > 2%%", idle)
	}
}
