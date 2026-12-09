//go:build windows && integration

package sensors

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/canary"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/etw"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

type testPolicy struct{}

func (testPolicy) Canaries() shieldv1.CanaryPolicy {
	return shieldv1.CanaryPolicy{Enabled: true, Locations: []string{shieldv1.CanaryDocuments, shieldv1.CanaryProfileRoot}, RotateDays: 30}
}

// Build completo con los canarios en un perfil falso dentro de TempDir y
// Defender apuntado a un canal que no existe: Defender queda degradado y
// el resto funciona.
func TestBuildEndToEnd(t *testing.T) {
	root := t.TempDir()
	docs := filepath.Join(root, "Documents")
	if err := os.MkdirAll(docs, 0o755); err != nil {
		t.Fatal(err)
	}
	inv := canary.Inventory{Profiles: []canary.Profile{{SID: "S-1-5-21-0-0-0-1001", Root: root, Folders: map[string]string{shieldv1.CanaryDocuments: docs}}}}
	dataDir := t.TempDir()
	res, err := BuildWith(Config{DataDir: dataDir, Policy: testPolicy{}, OwnPID: uint32(os.Getpid())}, Overrides{
		SessionName:       "RansomwareShield-IT-Build",
		CanaryDiscover:    func() (canary.Inventory, error) { return inv, nil },
		EphemeralCanaries: true,
		DefenderChannel:   "Microsoft-Windows-NoExiste/Operational",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan shieldv1.Signal, 256)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, s := range res.Sources {
		wg.Add(1)
		go func() { defer wg.Done(); s.Run(ctx, out) }()
	}
	closed := false
	shutdown := func() {
		if closed {
			return
		}
		closed = true
		cancel()
		if err := res.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		wg.Wait()
	}
	defer shutdown()

	status := func() map[string]string {
		m := map[string]string{}
		for _, s := range res.Sources {
			m[s.Name()] = s.Status()
		}
		return m
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		st := status()
		if st["etw"] == "ok" && st["canary"] == "ok" && st["vss"] == "ok" && st["defender"] != "starting" && st["scm"] == "ok" {
			t.Logf("estados: %v", st)
			if !strings.HasPrefix(st["defender"], "degraded: Defender no disponible") {
				t.Fatalf("defender = %q", st["defender"])
			}
			if st["filemon"] != "ok" || st["proc"] != "ok" {
				t.Fatalf("estados = %v", st)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("estados = %v", st)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if sk := res.SkippedCanaryLocations(); len(sk) != 0 {
		t.Fatalf("salteadas = %v", sk)
	}
	st, err := canary.LoadState(filepath.Join(dataDir, canary.StateFile))
	if err != nil || len(st.Canaries) != 6 {
		t.Fatalf("estado: %d canarios, %v", len(st.Canaries), err)
	}
	target := st.Canaries[0].Path

	// Un proceso ajeno escribe el canario: canary_modified con su PID, y el
	// enriquecedor completa imagen, hash y firmante.
	c := exec.Command(os.Getenv("ComSpec"), "/d", "/c", "echo", "x", ">>", target)
	if err := c.Run(); err != nil {
		t.Fatal(err)
	}
	var sig shieldv1.Signal
	timer := time.After(5 * time.Second)
wait:
	for {
		select {
		case s := <-out:
			if s.Type == shieldv1.SigCanaryModified && strings.EqualFold(s.Path, target) {
				sig = s
				break wait
			}
		case <-timer:
			t.Fatal("no llegó canary_modified")
		}
	}
	// Recién arrancado el enriquecedor todavía está calculando los procesos
	// vivos: si no llega en 300 ms la señal sigue sin firmante (por diseño).
	// Acá solo se verifica que el dato correcto llegue.
	base := sig
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		sig = base
		res.Enricher.Enrich(context.Background(), &sig)
		if sig.Signer != "" {
			break
		}
	}
	t.Logf("señal enriquecida: pid=%d image=%s sha=%s signer=%q", sig.PID, sig.Image, sig.ImageSHA256, sig.Signer)
	if sig.PID != uint32(c.Process.Pid) || !strings.EqualFold(sig.Image, filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")) ||
		len(sig.ImageSHA256) != 64 || !strings.HasPrefix(sig.Signer, "CN=Microsoft Windows") {
		t.Fatalf("señal = %+v", sig)
	}

	shutdown()
	for _, e := range st.Canaries {
		if _, err := os.Stat(e.Path); !os.IsNotExist(err) {
			t.Errorf("quedó el canario %s", e.Path)
		}
	}
	if _, err := etw.QuerySession("RansomwareShield-IT-Build"); err == nil {
		t.Error("quedó la sesión ETW")
	}
}

func TestCleanupWithoutState(t *testing.T) {
	if err := Cleanup(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
