package enrich

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

type fakeFS struct {
	mu        sync.Mutex
	images    map[uint32]string
	sizes     map[string]int64
	mtimes    map[string]int64
	hashCalls atomic.Int32
	hashDelay time.Duration
	signers   map[string]ports.SignerInfo
}

func newFakeFS() *fakeFS {
	return &fakeFS{
		images:  map[uint32]string{},
		sizes:   map[string]int64{},
		mtimes:  map[string]int64{},
		signers: map[string]ports.SignerInfo{},
	}
}

func (f *fakeFS) deps() Deps {
	return Deps{
		ImagePath: func(pid uint32) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if p, ok := f.images[pid]; ok {
				return p, nil
			}
			return "", errors.New("proceso terminado")
		},
		Stat: func(p string) (int64, int64, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			s, ok := f.sizes[p]
			if !ok {
				return 0, 0, errors.New("no existe")
			}
			return s, f.mtimes[p], nil
		},
		Hash: func(p string) (string, error) {
			f.hashCalls.Add(1)
			time.Sleep(f.hashDelay)
			return "sha-of-" + p, nil
		},
		Signer: func(p string) (ports.SignerInfo, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.signers[p], nil
		},
	}
}

func TestPrimeAndEnrichFromCache(t *testing.T) {
	fs := newFakeFS()
	img := `C:\Program Files\Backup\agent.exe`
	fs.images[100], fs.images[101] = img, img
	fs.sizes[img], fs.mtimes[img] = 1000, 1
	fs.signers[img] = ports.SignerInfo{Verified: true, Subject: "CN=Backup Corp, O=Backup Corp, C=US"}
	c := New(Config{}, fs.deps())
	defer c.Close()
	c.Prime(100, "")
	c.Prime(101, "")
	s := shieldv1.Signal{PID: 100, Type: shieldv1.SigCanaryModified}
	c.Enrich(context.Background(), &s)
	if s.Image != img || s.ImageSHA256 != "sha-of-"+img || s.Signer != "CN=Backup Corp, O=Backup Corp, C=US" {
		t.Fatalf("señal = %+v", s)
	}
	s2 := shieldv1.Signal{PID: 101}
	c.Enrich(context.Background(), &s2)
	if s2.ImageSHA256 == "" {
		t.Fatal("segundo proceso sin hash")
	}
	if n := fs.hashCalls.Load(); n != 1 {
		t.Fatalf("hash calculado %d veces; la caché por ruta+tamaño+fecha debería reusarlo", n)
	}
	// Si el binario cambia (otra fecha), se vuelve a calcular.
	fs.mu.Lock()
	fs.mtimes[img] = 2
	fs.images[102] = img
	fs.mu.Unlock()
	c.Prime(102, "")
	s3 := shieldv1.Signal{PID: 102}
	c.Enrich(context.Background(), &s3)
	if n := fs.hashCalls.Load(); n != 2 {
		t.Fatalf("hash calculado %d veces, quiero 2", n)
	}
}

func TestTimeoutLeavesNotAllowed(t *testing.T) {
	fs := newFakeFS()
	img := `C:\Users\ana\malo.exe`
	fs.images[200] = img
	fs.sizes[img] = 10
	fs.hashDelay = time.Second
	c := New(Config{Timeout: 50 * time.Millisecond}, fs.deps())
	defer c.Close()
	c.Prime(200, img)
	start := time.Now()
	s := shieldv1.Signal{PID: 200}
	c.Enrich(context.Background(), &s)
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("Enrich tardó %v", d)
	}
	if s.ImageSHA256 != "" || s.Signer != "" {
		t.Fatalf("sin datos a tiempo debería quedar vacío: %+v", s)
	}
	if s.Image != img {
		t.Fatalf("la imagen conocida del evento de inicio igual se completa: %q", s.Image)
	}
}

func TestUnverifiedSignerNotReported(t *testing.T) {
	fs := newFakeFS()
	img := `C:\x\y.exe`
	fs.images[300] = img
	fs.sizes[img] = 1
	fs.signers[img] = ports.SignerInfo{Verified: false, Subject: "CN=Falso"}
	c := New(Config{}, fs.deps())
	defer c.Close()
	s := shieldv1.Signal{PID: 300}
	c.Enrich(context.Background(), &s) // sin Prime: se calcula al vuelo
	if s.Signer != "" || s.ImageSHA256 == "" {
		t.Fatalf("señal = %+v", s)
	}
}

func TestLargeFileNotHashed(t *testing.T) {
	fs := newFakeFS()
	img := `C:\x\grande.exe`
	fs.images[400] = img
	fs.sizes[img] = 200 << 20
	c := New(Config{}, fs.deps())
	defer c.Close()
	s := shieldv1.Signal{PID: 400}
	c.Enrich(context.Background(), &s)
	if s.ImageSHA256 != "" || fs.hashCalls.Load() != 0 {
		t.Fatalf("archivo > 100 MB hasheado: %+v", s)
	}
	if s.Image != img {
		t.Fatalf("imagen = %q", s.Image)
	}
}

func TestExitedProcessKeepsInfoAndPIDReuse(t *testing.T) {
	fs := newFakeFS()
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	a, b := `C:\a.exe`, `C:\b.exe`
	fs.images[500] = a
	fs.sizes[a], fs.sizes[b] = 1, 1
	c := New(Config{Now: clock, Retention: time.Minute}, fs.deps())
	defer c.Close()
	c.Prime(500, a)
	if info, ok := c.Lookup(context.Background(), 500); !ok || info.Image != a {
		t.Fatalf("info = %+v", info)
	}
	c.Exited(500)
	fs.mu.Lock()
	delete(fs.images, 500)
	fs.mu.Unlock()
	if info, _ := c.Lookup(context.Background(), 500); info.Image != a {
		t.Fatalf("el proceso terminado debería recordarse: %+v", info)
	}
	// El PID se reutiliza con otra imagen.
	fs.mu.Lock()
	fs.images[500] = b
	fs.mu.Unlock()
	c.Prime(500, b)
	if info, _ := c.Lookup(context.Background(), 500); info.Image != b {
		t.Fatalf("PID reutilizado: %+v", info)
	}
}

// La señal del canario puede llegar antes que el evento de inicio de un
// proceso que ya terminó: Enrich espera a Prime dentro del timeout.
func TestSignalBeforeStartEvent(t *testing.T) {
	fs := newFakeFS()
	img := `C:\Users\ana\Downloads\corto.exe`
	fs.sizes[img] = 10
	c := New(Config{Timeout: 2 * time.Second}, fs.deps()) // el proceso ya no existe: ImagePath falla
	defer c.Close()
	go func() {
		time.Sleep(100 * time.Millisecond)
		c.Prime(600, img)
	}()
	s := shieldv1.Signal{PID: 600}
	start := time.Now()
	c.Enrich(context.Background(), &s)
	if s.Image != img || s.ImageSHA256 != "sha-of-"+img {
		t.Fatalf("señal = %+v", s)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("tardó %v", d)
	}
	// Sin Prime: vence el timeout y sigue sin datos.
	c2 := New(Config{Timeout: 50 * time.Millisecond}, fs.deps())
	defer c2.Close()
	s2 := shieldv1.Signal{PID: 601}
	c2.Enrich(context.Background(), &s2)
	if s2.Image != "" {
		t.Fatalf("señal = %+v", s2)
	}
	c2.Prime(601, img) // llega tarde: completa la entrada para próximas señales
	s3 := shieldv1.Signal{PID: 601}
	c2.Enrich(context.Background(), &s3)
	if s3.Image != img {
		t.Fatalf("señal tardía = %+v", s3)
	}
}

func TestSystemPID(t *testing.T) {
	c := New(Config{}, Deps{})
	defer c.Close()
	s := shieldv1.Signal{PID: 4}
	c.Enrich(context.Background(), &s)
	if s.Image != "System" {
		t.Fatalf("PID 4 = %q", s.Image)
	}
	s0 := shieldv1.Signal{}
	c.Enrich(context.Background(), &s0)
	if s0.Image != "" {
		t.Fatal("PID 0 no se enriquece")
	}
}
