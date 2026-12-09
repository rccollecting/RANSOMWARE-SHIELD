//go:build windows && integration

package proc

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/etw"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

type recCache struct {
	mu     sync.Mutex
	primed map[uint32]string
	exited map[uint32]bool
}

func (r *recCache) Prime(pid uint32, image string) {
	r.mu.Lock()
	r.primed[pid] = image
	r.mu.Unlock()
}

func (r *recCache) Exited(pid uint32) {
	r.mu.Lock()
	r.exited[pid] = true
	r.mu.Unlock()
}

func TestReadCommandLineLive(t *testing.T) {
	c := exec.Command(os.Getenv("SystemRoot")+`\System32\ping.exe`, "-n", "3", "127.0.0.1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Wait()
	cmd, err := ReadCommandLine(uint32(c.Process.Pid))
	if err != nil || !strings.Contains(cmd, "-n 3 127.0.0.1") {
		t.Fatalf("cmd=%q err=%v", cmd, err)
	}
}

// El comando de sabotaje NO se ejecuta: se lanza un proceso inocuo (ping) y
// se le inyecta la línea de comandos del laboratorio (armada por partes) al
// leerla, para probar el camino ETW -> sensor -> señal con el PID correcto.
func TestProcSensorDetectsWithPID(t *testing.T) {
	lab := strings.Join([]string{"vss" + "admin.exe", "delete", "shad" + "ows", "/all", "/quiet"}, " ")
	var target atomic.Uint32
	read := func(pid uint32) (string, error) {
		if pid == target.Load() {
			return lab, nil
		}
		return ReadCommandLine(pid)
	}
	hub := etw.NewHub(etw.HubConfig{SessionName: "RansomwareShield-IT-Proc"})
	cache := &recCache{primed: map[uint32]string{}, exited: map[uint32]bool{}}
	s := New(hub, Config{OwnPID: 1, ReadCmdLine: read, Cache: cache})
	own := New(hub, Config{OwnPID: uint32(os.Getpid()), ReadCmdLine: read}) // hijos del "agente"
	out := make(chan shieldv1.Signal, 32)
	ownOut := make(chan shieldv1.Signal, 32)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); hub.Run(ctx, make(chan shieldv1.Signal, 4)) }()
	go func() { defer wg.Done(); s.Run(ctx, out) }()
	go func() { defer wg.Done(); own.Run(ctx, ownOut) }()
	defer func() { cancel(); hub.Close(); wg.Wait() }()
	for deadline := time.Now().Add(15 * time.Second); !hub.Healthy(); {
		if time.Now().After(deadline) {
			t.Fatal("sesión ETW no arrancó")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)

	// Listar shadow copies es legítimo: no dispara.
	vl := exec.Command(os.Getenv("SystemRoot")+`\System32\`+"vss"+"admin.exe", "list", "shadows")
	_ = vl.Run()

	c := exec.Command(os.Getenv("SystemRoot")+`\System32\ping.exe`, "-n", "3", "127.0.0.1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	target.Store(uint32(c.Process.Pid))
	start := time.Now()
	select {
	case sig := <-out:
		t.Logf("detectado en %v: %s pid=%d %v", time.Since(start), sig.Type, sig.PID, sig.Detail)
		if sig.Type != shieldv1.SigShadowCopyDeleteCmd || sig.PID != uint32(c.Process.Pid) || sig.Path != "" {
			t.Fatalf("señal = %+v", sig)
		}
		if sig.Detail["rule"] != "vssadmin_delete_shadows" || sig.Detail["source"] != "ntquery" {
			t.Fatalf("detail = %v", sig.Detail)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no llegó shadow_copy_delete_cmd")
	}
	c.Wait()
	select {
	case sig := <-out:
		t.Fatalf("señal de más: %+v", sig)
	case sig := <-ownOut:
		t.Fatalf("hijo del agente no debería disparar: %+v", sig)
	case <-time.After(2 * time.Second):
	}
	var img string
	var primed, exited bool
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		cache.mu.Lock()
		img, primed = cache.primed[uint32(c.Process.Pid)]
		exited = cache.exited[uint32(c.Process.Pid)]
		cache.mu.Unlock()
		if primed && exited {
			break
		}
	}
	if !primed || !strings.HasSuffix(strings.ToLower(img), `\system32\ping.exe`) || !exited {
		t.Fatalf("enriquecedor: primed=%v img=%q exited=%v", primed, img, exited)
	}
	if strings.Contains(s.Status(), "failed") {
		t.Fatalf("status = %s", s.Status())
	}
}
