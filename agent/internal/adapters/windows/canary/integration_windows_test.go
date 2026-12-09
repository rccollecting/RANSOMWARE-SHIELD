//go:build windows && integration

package canary

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/etw"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Los canarios de estos tests van SOLO a carpetas temporales del test: el
// inventario se reemplaza por un perfil falso dentro de t.TempDir().

func fakeProfile(t *testing.T, folders ...string) (string, Inventory) {
	root := t.TempDir()
	if lp := longPath(root); lp != "" {
		root = lp
	}
	f := map[string]string{}
	for _, loc := range folders {
		d := filepath.Join(root, loc)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		f[loc] = d
	}
	return root, Inventory{Profiles: []Profile{{SID: "S-1-5-21-0-0-0-1001", Root: root, Folders: f}}}
}

func policy(locs ...string) func() shieldv1.CanaryPolicy {
	return func() shieldv1.CanaryPolicy {
		return shieldv1.CanaryPolicy{Enabled: true, Locations: locs, RotateDays: 30}
	}
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timeout esperando %s", what)
}

func expectSignal(t *testing.T, out <-chan shieldv1.Signal, d time.Duration, match func(shieldv1.Signal) bool) shieldv1.Signal {
	t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case s := <-out:
			if match(s) {
				return s
			}
			t.Logf("otra señal: %s pid=%d path=%s %v", s.Type, s.PID, s.Path, s.Detail)
		case <-timer.C:
			t.Fatal("no llegó la señal esperada")
		}
	}
}

func expectNoCanarySignal(t *testing.T, out <-chan shieldv1.Signal, d time.Duration) {
	t.Helper()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case s := <-out:
			if s.Type == shieldv1.SigCanaryModified || s.Type == shieldv1.SigCanaryShareRemote {
				t.Fatalf("señal inesperada: %s pid=%d %s %v", s.Type, s.PID, s.Path, s.Detail)
			}
		case <-timer.C:
			return
		}
	}
}

// runCmd corre cmd.exe (otro proceso, otro PID) y devuelve su PID.
func runCmd(t *testing.T, args ...string) int {
	t.Helper()
	c := exec.Command(os.Getenv("ComSpec"), append([]string{"/d", "/c"}, args...)...)
	if err := c.Run(); err != nil {
		t.Fatalf("cmd %v: %v", args, err)
	}
	return c.Process.Pid
}

func TestCanaryETWWithPID(t *testing.T) {
	_, inv := fakeProfile(t, shieldv1.CanaryDocuments, shieldv1.CanaryDesktop)
	dataDir := t.TempDir()
	hub := etw.NewHub(etw.HubConfig{SessionName: "RansomwareShield-IT-Canary", OwnPID: uint32(os.Getpid())})
	s, err := New(Config{
		DataDir: dataDir, Policy: policy(shieldv1.CanaryDocuments, shieldv1.CanaryDesktop, shieldv1.CanaryProfileRoot),
		OwnPID: uint32(os.Getpid()), Hub: hub, Ephemeral: true, RedeployAfter: time.Second,
		Discover: func() (Inventory, error) { return inv, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan shieldv1.Signal, 64)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() { hub.Run(ctx, out); done <- struct{}{} }()
	go func() { s.Run(ctx, out); done <- struct{}{} }()
	defer func() {
		cancel()
		<-done
		<-done
		hub.Close()
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dataDir, StateFile)); !os.IsNotExist(err) {
			t.Errorf("quedó el estado: %v", err)
		}
	}()
	waitFor(t, 15*time.Second, "sesión ETW y despliegue", func() bool { return hub.Healthy() && len(s.Deployed()) == 9 })
	deployed := s.Deployed()
	for _, e := range deployed {
		p, _ := windows.UTF16PtrFromString(e.Path)
		a, err := windows.GetFileAttributes(p)
		if err != nil || a&windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED == 0 {
			t.Fatalf("%s sin NOT_CONTENT_INDEXED (%x %v)", e.Path, a, err)
		}
		if !strings.HasPrefix(filepath.Base(e.Path), NamePrefix) {
			t.Fatalf("nombre %s", e.Path)
		}
	}
	if s.Status() != "ok" {
		t.Fatalf("status = %q", s.Status())
	}
	// El propio despliegue no disparó y leer tampoco dispara.
	runCmd(t, "type", deployed[0].Path, ">", "nul")
	expectNoCanarySignal(t, out, 2*time.Second)

	// Escritura desde otro proceso: canary_modified con su PID.
	target := deployed[1]
	start := time.Now()
	pid := runCmd(t, "echo", "x", ">>", target.Path)
	sig := expectSignal(t, out, 5*time.Second, func(s shieldv1.Signal) bool {
		return s.Type == shieldv1.SigCanaryModified && strings.EqualFold(s.Path, target.Path)
	})
	t.Logf("escritura detectada en %v: pid=%d detail=%v", time.Since(start), sig.PID, sig.Detail)
	if sig.PID != uint32(pid) || sig.Detail["source"] != "etw" {
		t.Fatalf("PID %d (quiero %d), detail %v", sig.PID, pid, sig.Detail)
	}
	// Se redespliega solo (sin disparar).
	waitFor(t, 10*time.Second, "redespliegue", func() bool { sum, _ := fileSHA256(target.Path); return sum == target.SHA256 })

	// Renombre (como hace un cifrador que agrega extensión).
	ren := deployed[2]
	pid = runCmd(t, "ren", ren.Path, filepath.Base(ren.Path)+".locked")
	sig = expectSignal(t, out, 5*time.Second, func(s shieldv1.Signal) bool {
		return s.Type == shieldv1.SigCanaryModified && strings.EqualFold(s.Path, ren.Path)
	})
	if sig.PID != uint32(pid) || sig.Detail["op"] != "rename" || !strings.HasSuffix(sig.Detail["new_path"], ".locked") {
		t.Fatalf("renombre: pid=%d detail=%v", sig.PID, sig.Detail)
	}
	os.Remove(ren.Path + ".locked")

	// Borrado.
	del := deployed[3]
	pid = runCmd(t, "del", "/f", "/q", del.Path)
	sig = expectSignal(t, out, 5*time.Second, func(s shieldv1.Signal) bool {
		return s.Type == shieldv1.SigCanaryModified && strings.EqualFold(s.Path, del.Path)
	})
	if sig.PID != uint32(pid) || sig.Detail["op"] != "delete" {
		t.Fatalf("borrado: pid=%d detail=%v", sig.PID, sig.Detail)
	}
	waitFor(t, 10*time.Second, "redespliegue tras borrado", func() bool { _, err := os.Stat(del.Path); return err == nil })
	expectNoCanarySignal(t, out, 2*time.Second)
}

func TestCanaryReadDirectoryChangesFallback(t *testing.T) {
	_, inv := fakeProfile(t, shieldv1.CanaryDocuments)
	dataDir := t.TempDir()
	s, err := New(Config{
		DataDir: dataDir, Policy: policy(shieldv1.CanaryDocuments), OwnPID: uint32(os.Getpid()),
		Ephemeral: true, RedeployAfter: 500 * time.Millisecond, Kinds: []string{KindDocx},
		Discover: func() (Inventory, error) { return inv, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan shieldv1.Signal, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, out); close(done) }()
	defer func() {
		cancel()
		<-done
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	waitFor(t, 10*time.Second, "despliegue", func() bool { return len(s.Deployed()) == 1 })
	if !strings.HasPrefix(s.Status(), "degraded: sin ETW") {
		t.Fatalf("status = %q", s.Status())
	}
	e := s.Deployed()[0]
	start := time.Now()
	runCmd(t, "echo", "cifrado", ">", e.Path)
	sig := expectSignal(t, out, 3*time.Second, func(x shieldv1.Signal) bool { return x.Type == shieldv1.SigCanaryModified })
	t.Logf("ReadDirectoryChangesW detectó en %v: %v", time.Since(start), sig.Detail)
	if sig.PID != 0 || sig.Detail["source"] != "rdcw" || !strings.EqualFold(sig.Path, e.Path) {
		t.Fatalf("señal = %+v", sig)
	}
	// El redespliegue propio no vuelve a disparar.
	waitFor(t, 5*time.Second, "redespliegue", func() bool { sum, _ := fileSHA256(e.Path); return sum == e.SHA256 })
	expectNoCanarySignal(t, out, 2*time.Second)
}

func TestCanarySyncFolders(t *testing.T) {
	root, inv := fakeProfile(t, shieldv1.CanaryDocuments, shieldv1.CanaryDesktop)
	// Documentos "sincronizado" con Google Drive (marca del cliente).
	docs := filepath.Join(root, shieldv1.CanaryDocuments)
	ini := "[.ShellClassInfo]\r\nIconResource=C:\\Program Files\\Google\\Drive File Stream\\1.0\\GoogleDriveFS.exe,23\r\n"
	if err := os.WriteFile(filepath.Join(docs, "desktop.ini"), []byte(ini), 0o644); err != nil {
		t.Fatal(err)
	}
	dataDir := t.TempDir()
	s, err := New(Config{
		DataDir: dataDir, Policy: policy(shieldv1.CanaryDocuments, shieldv1.CanaryDesktop), OwnPID: uint32(os.Getpid()),
		Ephemeral: true, Kinds: []string{KindPDF}, RescanEvery: 500 * time.Millisecond,
		Discover: func() (Inventory, error) { return inv, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan shieldv1.Signal, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, out); close(done) }()
	defer func() {
		cancel()
		<-done
		s.Close()
	}()
	waitFor(t, 10*time.Second, "despliegue", func() bool { return len(s.Deployed()) == 2 })
	dirs := map[string]bool{}
	for _, e := range s.Deployed() {
		dirs[strings.ToLower(e.Dir)] = true
	}
	desktop := filepath.Join(root, shieldv1.CanaryDesktop)
	if dirs[strings.ToLower(docs)] || !dirs[strings.ToLower(desktop)] || !dirs[strings.ToLower(root)] {
		t.Fatalf("ubicaciones = %v", dirs)
	}
	sk := s.Skipped()
	if len(sk) != 1 || !strings.Contains(sk[0], "google_drive") {
		t.Fatalf("salteadas = %v", sk)
	}
	// El escritorio pasa a sincronizarse con Dropbox: el canario se retira
	// sin señal y se informa.
	var deskCanary string
	for _, e := range s.Deployed() {
		if strings.EqualFold(e.Dir, desktop) {
			deskCanary = e.Path
		}
	}
	if err := os.WriteFile(filepath.Join(desktop, ".dropbox"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "retiro", func() bool { _, err := os.Stat(deskCanary); return os.IsNotExist(err) })
	expectNoCanarySignal(t, out, 2*time.Second)
	if sk := s.Skipped(); len(sk) != 2 {
		t.Fatalf("salteadas = %v", sk)
	}
}

// Solo lectura: descubre perfiles, volúmenes, shares y raíces de
// sincronización reales y arma el plan, SIN desplegar nada.
func TestDiscoverReadOnly(t *testing.T) {
	inv, err := Discover()
	if err != nil {
		t.Logf("inventario parcial: %v", err)
	}
	for _, p := range inv.Profiles {
		t.Logf("perfil %s %s %v", p.SID, p.Root, p.Folders)
	}
	t.Logf("volúmenes=%v shares=%v raíces=%v huella=%s", inv.Volumes, inv.Shares, inv.Roots, Fingerprint())
	if len(inv.Profiles) == 0 || len(inv.Volumes) == 0 {
		t.Fatal("sin perfiles o volúmenes")
	}
	for _, s := range inv.Shares {
		if strings.HasSuffix(s.Name, "$") {
			t.Fatalf("share administrativo: %v", s)
		}
	}
	det := &Detector{Roots: inv.Roots, FS: &winFS{}}
	pl, skipped := Plan(PlanInput{Policy: shieldv1.DefaultPolicy().Canaries, Profiles: inv.Profiles, Volumes: inv.Volumes, Shares: inv.Shares, Exists: dirExists, Synced: det.Synced})
	for _, p := range pl {
		t.Logf("irían canarios en %s (%s, share=%v)", p.Dir, p.Location, p.Share)
	}
	t.Logf("salteadas: %v", skipped)
}

func TestCleanupRemovesListed(t *testing.T) {
	_, inv := fakeProfile(t, shieldv1.CanaryDocuments)
	dataDir := t.TempDir()
	s, err := New(Config{
		DataDir: dataDir, Policy: policy(shieldv1.CanaryDocuments, shieldv1.CanaryProfileRoot), OwnPID: uint32(os.Getpid()),
		Discover: func() (Inventory, error) { return inv, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, make(chan shieldv1.Signal, 8)); close(done) }()
	waitFor(t, 10*time.Second, "despliegue", func() bool { return len(s.Deployed()) == 6 })
	cancel()
	<-done
	s.Close() // sin Ephemeral: los canarios quedan
	paths := s.Deployed()
	for _, e := range paths {
		if _, err := os.Stat(e.Path); err != nil {
			t.Fatalf("Close no debería borrar: %v", err)
		}
	}
	if err := Cleanup(dataDir); err != nil {
		t.Fatal(err)
	}
	for _, e := range paths {
		if _, err := os.Stat(e.Path); !os.IsNotExist(err) {
			t.Fatalf("Cleanup no borró %s", e.Path)
		}
	}
}
