// Package enrich completa Image, ImageSHA256 y Signer de cada señal a
// partir del PID (design §4.1). Calcula hash y firmante cuando arranca cada
// proceso (y al iniciar, para los ya vivos), así que ante un canario el
// chequeo de allowlist es una lectura de caché. Si el dato no está en 300 ms
// la señal sigue sin él ("no permitido"). La caché es lógica pura con
// dependencias inyectables.
package enrich

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Deps son las operaciones del sistema (las reales están en Windows).
type Deps struct {
	// ImagePath devuelve la ruta completa (DOS) del ejecutable del PID.
	ImagePath func(pid uint32) (string, error)
	// Stat devuelve tamaño y fecha de modificación (UnixNano).
	Stat func(path string) (size int64, mtime int64, err error)
	// Hash calcula el SHA-256 en hex minúscula.
	Hash func(path string) (string, error)
	// Signer verifica Authenticode (embebido o por catálogo).
	Signer func(path string) (ports.SignerInfo, error)
}

// Config ajusta la caché.
type Config struct {
	Timeout     time.Duration // 300 ms
	MaxHashSize int64         // 100 MB: más grande no se hashea
	Workers     int           // cálculos en paralelo (bajo, para no gastar CPU)
	Retention   time.Duration // cuánto se recuerda un proceso que terminó
	MaxProcs    int
	MaxFiles    int
	Now         func() time.Time
}

func (c *Config) defaults() {
	if c.Timeout <= 0 {
		c.Timeout = 300 * time.Millisecond
	}
	if c.MaxHashSize <= 0 {
		c.MaxHashSize = 100 << 20
	}
	if c.Workers <= 0 {
		c.Workers = 2
	}
	if c.Retention <= 0 {
		c.Retention = 10 * time.Minute
	}
	if c.MaxProcs <= 0 {
		c.MaxProcs = 8192
	}
	if c.MaxFiles <= 0 {
		c.MaxFiles = 4096
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// Info es lo que sabemos de un proceso.
type Info struct {
	Image  string
	SHA256 string
	Signer ports.SignerInfo
}

type fileKey struct {
	path  string
	size  int64
	mtime int64
}

type fileEntry struct {
	done   chan struct{}
	sha    string
	signer ports.SignerInfo
}

type procEntry struct {
	image   string // ruta conocida (del evento de inicio o de QueryFullProcessImageName)
	queued  bool
	started bool
	// adhoc: la creó Lookup (llegó una señal antes que el evento de inicio).
	adhoc   bool
	done    chan struct{}
	info    Info
	exited  time.Time
	touched time.Time
}

// Cache implementa ports.Enricher.
type Cache struct {
	cfg  Config
	deps Deps

	mu    sync.Mutex
	procs map[uint32]*procEntry
	files map[fileKey]*fileEntry

	jobs   chan uint32
	stop   chan struct{}
	wg     sync.WaitGroup
	closed bool
}

var _ ports.Enricher = (*Cache)(nil)

// New crea la caché y arranca los workers.
func New(cfg Config, deps Deps) *Cache {
	cfg.defaults()
	c := &Cache{
		cfg: cfg, deps: deps,
		procs: map[uint32]*procEntry{},
		files: map[fileKey]*fileEntry{},
		jobs:  make(chan uint32, 4096),
		stop:  make(chan struct{}),
	}
	for i := 0; i < cfg.Workers; i++ {
		c.wg.Add(1)
		go c.worker()
	}
	return c
}

// Close detiene los workers.
func (c *Cache) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()
	close(c.stop)
	c.wg.Wait()
}

func (c *Cache) worker() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stop:
			return
		case pid := <-c.jobs:
			c.compute(pid)
		}
	}
}

// Prime registra un proceso que arrancó (o que ya estaba vivo) y encola el
// cálculo de hash y firmante. image puede venir vacío.
func (c *Cache) Prime(pid uint32, image string) {
	if pid <= 4 {
		return
	}
	c.mu.Lock()
	now := c.cfg.Now()
	if e := c.procs[pid]; e != nil && e.adhoc && !isDone(e) {
		// Una señal esperaba a este proceso: se completa esa misma entrada.
		if image != "" {
			e.image = image
		}
		e.adhoc, e.started, e.queued = false, false, false
		c.mu.Unlock()
		c.enqueue(pid, e)
		return
	}
	e := &procEntry{image: image, done: make(chan struct{}), touched: now}
	c.procs[pid] = e // un inicio nuevo reemplaza (PID reutilizado)
	c.gcLocked(now)
	c.mu.Unlock()
	c.enqueue(pid, e)
}

// Exited marca que el proceso terminó: se recuerda por Retention para las
// señales que lleguen tarde (por ejemplo, el agregador de archivos).
func (c *Cache) Exited(pid uint32) {
	c.mu.Lock()
	if e := c.procs[pid]; e != nil && e.exited.IsZero() {
		e.exited = c.cfg.Now()
	}
	c.mu.Unlock()
}

func (c *Cache) enqueue(pid uint32, e *procEntry) {
	c.mu.Lock()
	if e.queued || c.closed {
		c.mu.Unlock()
		return
	}
	e.queued = true
	c.mu.Unlock()
	select {
	case c.jobs <- pid:
	default:
		// Cola llena (ráfaga de procesos): se calcula en el momento.
		go c.compute(pid)
	}
}

func (c *Cache) compute(pid uint32) {
	c.mu.Lock()
	e := c.procs[pid]
	if e == nil || e.started {
		c.mu.Unlock()
		return
	}
	e.started = true
	info := Info{Image: e.image}
	adhoc := e.adhoc
	c.mu.Unlock()
	if c.deps.ImagePath != nil {
		if p, err := c.deps.ImagePath(pid); err == nil && p != "" {
			info.Image = p
		}
	}
	if info.Image == "" && adhoc {
		// El proceso ya terminó y todavía no llegó su evento de inicio: se
		// espera a Prime (Lookup corta por timeout si no llega).
		c.mu.Lock()
		if e.adhoc {
			e.started, e.queued = false, false
		}
		c.mu.Unlock()
		return
	}
	if info.Image != "" && isLocalPath(info.Image) {
		if fe := c.file(info.Image); fe != nil {
			info.SHA256, info.Signer = fe.sha, fe.signer
		}
	}
	c.mu.Lock()
	if !isDone(e) {
		e.info = info
		close(e.done)
	}
	c.mu.Unlock()
}

func isDone(e *procEntry) bool {
	select {
	case <-e.done:
		return true
	default:
		return false
	}
}

// isLocalPath descarta rutas NT sin traducir o vacías.
func isLocalPath(p string) bool {
	return len(p) >= 3 && (p[1] == ':' || strings.HasPrefix(p, `\\`))
}

// file calcula (o reutiliza) hash y firmante del archivo.
func (c *Cache) file(path string) *fileEntry {
	if c.deps.Stat == nil {
		return nil
	}
	size, mtime, err := c.deps.Stat(path)
	if err != nil {
		return nil
	}
	k := fileKey{path: strings.ToLower(path), size: size, mtime: mtime}
	c.mu.Lock()
	fe := c.files[k]
	if fe == nil {
		if len(c.files) >= c.cfg.MaxFiles {
			for kk, v := range c.files { // descarte simple: la mitad
				select {
				case <-v.done:
					delete(c.files, kk)
				default:
				}
				if len(c.files) < c.cfg.MaxFiles/2 {
					break
				}
			}
		}
		fe = &fileEntry{done: make(chan struct{})}
		c.files[k] = fe
		c.mu.Unlock()
		if size <= c.cfg.MaxHashSize && c.deps.Hash != nil {
			if h, err := c.deps.Hash(path); err == nil {
				fe.sha = h
			}
		}
		if c.deps.Signer != nil {
			if s, err := c.deps.Signer(path); err == nil {
				fe.signer = s
			}
		}
		close(fe.done)
		return fe
	}
	c.mu.Unlock()
	<-fe.done
	return fe
}

func (c *Cache) gcLocked(now time.Time) {
	if len(c.procs) < c.cfg.MaxProcs && len(c.procs)%256 != 0 {
		return
	}
	for pid, e := range c.procs {
		if !e.exited.IsZero() && now.Sub(e.exited) > c.cfg.Retention {
			delete(c.procs, pid)
		}
	}
	for len(c.procs) >= c.cfg.MaxProcs {
		var oldest uint32
		var ot time.Time
		first := true
		for pid, e := range c.procs {
			if first || e.touched.Before(ot) {
				oldest, ot, first = pid, e.touched, false
			}
		}
		delete(c.procs, oldest)
	}
}

// Lookup devuelve lo que se sabe del PID, esperando hasta el timeout.
func (c *Cache) Lookup(ctx context.Context, pid uint32) (Info, bool) {
	if pid == 4 {
		return Info{Image: "System"}, true
	}
	if pid == 0 {
		return Info{}, false
	}
	c.mu.Lock()
	e := c.procs[pid]
	if e == nil {
		// Proceso que no vimos arrancar (por ejemplo, la sesión ETW estaba
		// caída): se calcula ahora.
		e = &procEntry{done: make(chan struct{}), touched: c.cfg.Now(), adhoc: true}
		c.procs[pid] = e
	}
	e.touched = c.cfg.Now()
	urgent := !e.started
	c.mu.Unlock()
	c.enqueue(pid, e)
	if urgent {
		// Hay una señal esperando: no hace cola detrás del arranque.
		go c.compute(pid)
	}
	t := time.NewTimer(c.cfg.Timeout)
	defer t.Stop()
	select {
	case <-e.done:
		c.mu.Lock()
		info := e.info
		c.mu.Unlock()
		return info, true
	case <-t.C:
	case <-ctx.Done():
	}
	c.mu.Lock()
	img := e.image
	c.mu.Unlock()
	return Info{Image: img}, false
}

// Enrich implementa ports.Enricher: completa Image (ruta completa del
// ejecutable), ImageSHA256 y Signer (solo si la firma verificó).
func (c *Cache) Enrich(ctx context.Context, s *shieldv1.Signal) {
	if s == nil || s.PID == 0 {
		return
	}
	info, _ := c.Lookup(ctx, s.PID)
	if s.Image == "" {
		s.Image = info.Image
	}
	if s.ImageSHA256 == "" {
		s.ImageSHA256 = info.SHA256
	}
	if s.Signer == "" && info.Signer.Verified {
		s.Signer = info.Signer.Subject
	}
}
