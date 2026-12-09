//go:build windows

package canary

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/windows/etw"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Config del sensor de canarios.
type Config struct {
	DataDir string
	Policy  func() shieldv1.CanaryPolicy
	OwnPID  uint32
	Logger  *slog.Logger
	// Hub da los eventos Kernel-File con PID. Sin hub quedan solo los
	// respaldos (ReadDirectoryChangesW y hash).
	Hub *etw.Hub

	// Ajustes y reemplazos (tests y diagnóstico).
	Discover             func() (Inventory, error)
	DisableSyncDetection bool
	Kinds                []string
	HashEvery            time.Duration // 60 s
	CheapEvery           time.Duration // 60 s: sesiones nuevas, SyncRootManager, política, rotación
	RescanEvery          time.Duration // 1 h
	RedeployAfter        time.Duration // 10 s
	RDCWGrace            time.Duration // 3 s con ETW sano
	// Ephemeral hace que Close borre los canarios y el estado (tests).
	Ephemeral bool
}

func (c *Config) defaults() {
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Policy == nil {
		c.Policy = func() shieldv1.CanaryPolicy { return shieldv1.DefaultPolicy().Canaries }
	}
	if c.Discover == nil {
		c.Discover = Discover
	}
	if c.HashEvery <= 0 {
		c.HashEvery = 60 * time.Second
	}
	if c.CheapEvery <= 0 {
		c.CheapEvery = 60 * time.Second
	}
	if c.RescanEvery <= 0 {
		c.RescanEvery = time.Hour
	}
	if c.RedeployAfter <= 0 {
		c.RedeployAfter = 10 * time.Second
	}
	if c.RDCWGrace <= 0 {
		c.RDCWGrace = 3 * time.Second
	}
}

type pendingCheck struct {
	path string
	due  time.Time
	why  string
}

// Sensor despliega los canarios y emite canary_modified / canary_share_remote.
type Sensor struct {
	cfg       Config
	log       *slog.Logger
	files     <-chan etw.FileEvent
	statePath string

	mu      sync.Mutex // state, skipped, status
	state   State
	skipped []string
	status  string

	runMu sync.Mutex // serializa despliegue/retiro con Close

	// Solo los usa la goroutine de Run.
	ix        *Index
	guard     *Guard
	devs      *etw.DeviceMap
	watcher   *Watcher
	changes   chan DirChange
	pending   map[string]pendingCheck
	redeploys map[string]time.Time
	lastFP    string
	lastPol   string
	period    int64
}

// New crea el sensor. Se suscribe al hub (si hay) antes de que arranque.
func New(cfg Config) (*Sensor, error) {
	cfg.defaults()
	if cfg.DataDir == "" {
		return nil, errors.New("canary: falta DataDir")
	}
	s := &Sensor{
		cfg: cfg, log: cfg.Logger.With("sensor", "canary"),
		statePath: filepath.Join(cfg.DataDir, StateFile),
		status:    "starting",
		guard:     NewGuard(),
		pending:   map[string]pendingCheck{},
		redeploys: map[string]time.Time{},
		changes:   make(chan DirChange, 256),
	}
	st, err := LoadState(s.statePath)
	if err != nil {
		// Estado corrupto: se aparta (para diagnóstico) y se arranca de cero.
		s.log.Error("estado de canarios ilegible; se reinicia", "err", err)
		_ = os.Rename(s.statePath, s.statePath+".corrupt")
	}
	s.state = st
	if cfg.Hub != nil {
		s.files = cfg.Hub.SubscribeFiles(16384)
	}
	return s, nil
}

// Name implementa ports.SignalSource.
func (s *Sensor) Name() string { return "canary" }

// Status implementa ports.SignalSource.
func (s *Sensor) Status() string {
	s.mu.Lock()
	st := s.status
	s.mu.Unlock()
	if st != "ok" {
		return st
	}
	if s.cfg.Hub == nil || !s.cfg.Hub.Healthy() {
		return "degraded: sin ETW, respaldo ReadDirectoryChangesW y hash cada 60 s (sin PID)"
	}
	return "ok"
}

func (s *Sensor) setStatus(st string) {
	s.mu.Lock()
	s.status = st
	s.mu.Unlock()
}

// Skipped devuelve las ubicaciones salteadas por estar sincronizadas.
func (s *Sensor) Skipped() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.skipped...)
}

// Deployed devuelve los canarios desplegados.
func (s *Sensor) Deployed() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Entry(nil), s.state.Canaries...)
}

// Run despliega y vigila hasta que ctx se cancela.
func (s *Sensor) Run(ctx context.Context, out chan<- shieldv1.Signal) error {
	s.devs = etw.LoadDeviceMap()
	w, err := NewWatcher(s.changes)
	if err != nil {
		s.log.Error("ReadDirectoryChangesW no disponible", "err", err)
	}
	s.mu.Lock()
	s.watcher = w
	s.mu.Unlock()
	s.reconcile("inicio")

	tick := time.NewTicker(250 * time.Millisecond)
	hashT := time.NewTicker(s.cfg.HashEvery)
	cheapT := time.NewTicker(s.cfg.CheapEvery)
	rescanT := time.NewTicker(s.cfg.RescanEvery)
	devT := time.NewTicker(5 * time.Minute)
	defer func() {
		tick.Stop()
		hashT.Stop()
		cheapT.Stop()
		rescanT.Stop()
		devT.Stop()
	}()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-s.files:
			if !s.onFile(ctx, out, ev) {
				return nil
			}
		case ch := <-s.changes:
			s.onDirChange(ch)
		case <-tick.C:
			if !s.processPending(ctx, out) {
				return nil
			}
		case <-hashT.C:
			if !s.hashCheck(ctx, out) {
				return nil
			}
			s.guard.GC(time.Now())
		case <-cheapT.C:
			pol := s.cfg.Policy()
			if Fingerprint() != s.lastFP || policyKey(pol) != s.lastPol || Period(time.Now(), pol.RotateDays) != s.period {
				s.reconcile("cambio de sesiones, sincronización, política o período")
			}
		case <-rescanT.C:
			s.reconcile("escaneo periódico")
		case <-devT.C:
			s.devs = etw.LoadDeviceMap()
		}
	}
}

func policyKey(p shieldv1.CanaryPolicy) string {
	return fmt.Sprintf("%v|%s|%d", p.Enabled, strings.Join(p.Locations, ","), p.RotateDays)
}

func (s *Sensor) emit(ctx context.Context, out chan<- shieldv1.Signal, sig shieldv1.Signal) bool {
	select {
	case out <- sig:
		return true
	case <-ctx.Done():
		return false
	}
}

// onFile procesa un evento ETW. El filtro barato es el prefijo "!0" del
// nombre: el resto de los eventos no cuesta más que eso.
func (s *Sensor) onFile(ctx context.Context, out chan<- shieldv1.Signal, ev etw.FileEvent) bool {
	if ev.PID == s.cfg.OwnPID {
		return true
	}
	for i, p := range [2]string{ev.Path, ev.NewPath} {
		if p == "" || !LooksLikeCanary(p[strings.LastIndexByte(p, '\\')+1:]) {
			continue
		}
		dos := s.devs.ToDOS(p)
		e := s.ix.Lookup(dos)
		if e == nil && strings.Contains(dos, "~") {
			if lp := longPath(dos); lp != "" {
				e = s.ix.Lookup(lp)
			}
		}
		if e == nil {
			continue
		}
		op := ev.Op.String()
		newPath := ""
		if ev.Op == etw.OpRename {
			if i == 0 {
				newPath = s.devs.ToDOS(ev.NewPath)
			} else {
				op = "replaced_by_rename"
			}
		}
		return s.fire(ctx, out, e, ev.PID, ev.TS, op, "etw", newPath)
	}
	return true
}

func (s *Sensor) fire(ctx context.Context, out chan<- shieldv1.Signal, e *Entry, pid uint32, ts time.Time, op, source, newPath string) bool {
	now := time.Now()
	if !s.guard.Fire(e.Path, pid, now) {
		return true
	}
	s.redeploys[key(e.Path)] = now.Add(s.cfg.RedeployAfter)
	typ := shieldv1.SigCanaryModified
	if pid == 4 {
		// System escribe en nombre de un cliente SMB: el atacante es remoto.
		typ = shieldv1.SigCanaryShareRemote
	}
	sig := shieldv1.Signal{
		TS: ts, Type: typ, PID: pid, Path: e.Path,
		Detail: map[string]string{
			"op": op, "source": source, "location": e.Location, "kind": e.Kind,
			"share": strconv.FormatBool(e.Share),
		},
	}
	if newPath != "" {
		sig.Detail["new_path"] = newPath
	}
	s.log.Warn("canario tocado", "type", typ, "pid", pid, "path", e.Path, "op", op, "source", source)
	return s.emit(ctx, out, sig)
}

// onDirChange agenda la verificación de los canarios afectados. Con ETW
// sano se espera RDCWGrace: si ETW ya lo informó (con PID), no se repite.
func (s *Sensor) onDirChange(ch DirChange) {
	now := time.Now()
	grace := time.Duration(0)
	if s.cfg.Hub != nil && s.cfg.Hub.Healthy() {
		grace = s.cfg.RDCWGrace
	}
	schedule := func(e *Entry, why string) {
		if _, ok := s.pending[key(e.Path)]; !ok {
			s.pending[key(e.Path)] = pendingCheck{path: e.Path, due: now.Add(grace), why: why}
		}
	}
	if ch.Overflow || ch.Lost {
		if ch.Lost {
			s.log.Warn("carpeta de canarios ya no vigilada", "dir", ch.Dir)
		}
		for _, e := range s.Deployed() {
			if strings.EqualFold(filepath.Clean(e.Dir), filepath.Clean(ch.Dir)) {
				if ix := s.ix.Lookup(e.Path); ix != nil {
					schedule(ix, "overflow")
				}
			}
		}
		return
	}
	for _, n := range ch.Changes {
		if e := s.ix.LookupInDir(ch.Dir, n.Name); e != nil {
			schedule(e, actionName(n.Action))
		}
	}
}

func actionName(a uint32) string {
	switch a {
	case ActionAdded:
		return "added"
	case ActionRemoved:
		return "removed"
	case ActionModified:
		return "modified"
	case ActionRenamedOldName:
		return "renamed"
	case ActionRenamedNewName:
		return "replaced_by_rename"
	}
	return "changed"
}

func (s *Sensor) processPending(ctx context.Context, out chan<- shieldv1.Signal) bool {
	now := time.Now()
	for k, pc := range s.pending {
		if now.Before(pc.due) {
			continue
		}
		delete(s.pending, k)
		e := s.ix.Lookup(pc.path)
		if e == nil || s.guard.Broken(e.Path) || s.guard.RecentlyFired(e.Path, now, 30*time.Second) {
			continue
		}
		changed, what := s.verify(e)
		if !changed {
			continue
		}
		if !s.fire(ctx, out, e, 0, now, pc.why+":"+what, "rdcw", "") {
			return false
		}
	}
	for k, due := range s.redeploys {
		if now.Before(due) {
			continue
		}
		delete(s.redeploys, k)
		if e := s.ix.Lookup(k); e != nil {
			s.redeploy(e)
		}
	}
	return true
}

// verify compara el canario con lo desplegado.
func (s *Sensor) verify(e *Entry) (bool, string) {
	sum, err := fileSHA256(e.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return true, "missing"
	}
	if err != nil {
		return false, "" // abierto en exclusiva u otro error: el próximo chequeo lo ve
	}
	if sum != e.SHA256 {
		return true, "content_changed"
	}
	return false, ""
}

// hashCheck es el respaldo de 60 s: detecta cambios aunque ETW y
// ReadDirectoryChangesW no los hayan visto.
func (s *Sensor) hashCheck(ctx context.Context, out chan<- shieldv1.Signal) bool {
	now := time.Now()
	for _, de := range s.Deployed() {
		e := s.ix.Lookup(de.Path)
		if e == nil {
			continue
		}
		changed, what := s.verify(e)
		if !changed {
			s.guard.Restored(e.Path)
			continue
		}
		if s.guard.Broken(e.Path) {
			if _, ok := s.redeploys[key(e.Path)]; !ok {
				s.redeploys[key(e.Path)] = now.Add(s.cfg.RedeployAfter)
			}
			continue
		}
		if !s.fire(ctx, out, e, 0, now, what, "hashcheck", "") {
			return false
		}
	}
	return true
}

// redeploy vuelve a poner el contenido original del canario.
func (s *Sensor) redeploy(e *Entry) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if changed, _ := s.verify(e); !changed {
		s.guard.Restored(e.Path)
		return
	}
	content, err := Generate(e.Kind, e.Seed, e.Created)
	if err != nil {
		return
	}
	if err := writeCanary(e.Path, content, true); err != nil {
		s.log.Warn("no se pudo redesplegar el canario; se reintenta", "path", e.Path, "err", err)
		s.redeploys[key(e.Path)] = time.Now().Add(time.Minute)
		return
	}
	s.guard.Restored(e.Path)
	s.ix = NewIndex(s.Deployed(), pathAliases) // el alias 8.3 puede cambiar
	s.log.Info("canario redesplegado", "path", e.Path)
}

// reconcile descubre ubicaciones, despliega lo que falta y retira lo que
// sobra (rotación, carpeta que pasó a sincronizarse, política).
func (s *Sensor) reconcile(reason string) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	pol := s.cfg.Policy()
	now := time.Now()
	inv, err := s.cfg.Discover()
	if err != nil {
		s.log.Warn("inventario parcial de ubicaciones", "err", err)
	}
	var synced func(string) (SyncRoot, bool)
	if !s.cfg.DisableSyncDetection {
		det := &Detector{Roots: inv.Roots, FS: &winFS{}}
		synced = det.Synced
	}
	placements, skipped := Plan(PlanInput{
		Policy: pol, Profiles: inv.Profiles, Volumes: inv.Volumes, Shares: inv.Shares,
		Exists: dirExists, Synced: synced,
	})
	period := Period(now, pol.RotateDays)
	s.mu.Lock()
	secret := s.state.SecretBytes()
	current := append([]Entry(nil), s.state.Canaries...)
	s.mu.Unlock()
	diff := Reconcile(current, Desired(secret, placements, s.cfg.Kinds, period, now))

	// 1. Retirar: primero se marca en el estado (si el agente muere en el
	// medio, el próximo arranque termina el retiro), después se borra.
	if len(diff.Remove) > 0 {
		retiring := map[string]bool{}
		for _, e := range diff.Remove {
			retiring[key(e.Path)] = true
		}
		s.mu.Lock()
		for i := range s.state.Canaries {
			if retiring[key(s.state.Canaries[i].Path)] {
				s.state.Canaries[i].Retiring = true
			}
		}
		_ = SaveState(s.statePath, s.state)
		s.mu.Unlock()
		s.ix = NewIndex(s.Deployed(), pathAliases) // deja de vigilarlos
		for _, e := range diff.Remove {
			if err := removeCanary(e.Path); err != nil {
				s.log.Warn("no se pudo retirar un canario", "path", e.Path, "err", err)
			}
		}
	}
	// 2. Crear.
	var created []Entry
	var failed int
	for _, e := range diff.Create {
		content, err := Generate(e.Kind, e.Seed, e.Created)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(content)
		e.SHA256 = hex.EncodeToString(sum[:])
		if cur, err := fileSHA256(e.Path); err == nil {
			if cur != e.SHA256 {
				// Hay un archivo ajeno con ese nombre: no se pisa.
				s.log.Warn("ya existe un archivo con el nombre del canario; se saltea", "path", e.Path)
				failed++
				continue
			}
			created = append(created, e) // quedó de un despliegue interrumpido
			continue
		}
		if err := writeCanary(e.Path, content, false); err != nil {
			s.log.Warn("no se pudo desplegar un canario", "path", e.Path, "err", err)
			failed++
			continue
		}
		created = append(created, e)
	}
	total := len(diff.Keep) + len(created)
	var status string
	switch {
	case !pol.Enabled:
		status = "degraded: canarios desactivados por política"
	case total == 0 && len(placements) == 0:
		status = "degraded: ninguna ubicación disponible para canarios"
	case total == 0:
		status = fmt.Sprintf("failed: no se pudo desplegar ningún canario (%d errores)", failed)
	case failed > 0:
		status = fmt.Sprintf("degraded: %d canarios sin desplegar", failed)
	default:
		status = "ok"
	}
	s.ix = NewIndex(append(append([]Entry(nil), diff.Keep...), created...), pathAliases)
	if s.watcher != nil {
		for _, err := range s.watcher.Set(s.ix.Dirs()) {
			s.log.Warn("ReadDirectoryChangesW no pudo vigilar una carpeta", "err", err)
		}
	}
	s.lastFP, s.lastPol, s.period = Fingerprint(), policyKey(pol), period
	s.mu.Lock()
	s.state.Canaries = append(diff.Keep, created...)
	s.state.Skipped = skipped
	s.skipped = skipped
	if err := SaveState(s.statePath, s.state); err != nil {
		s.log.Error("no se pudo guardar el estado de canarios", "err", err)
	}
	s.status = status
	s.mu.Unlock()
	s.log.Info("canarios conciliados", "motivo", reason, "desplegados", total,
		"nuevos", len(created), "retirados", len(diff.Remove), "salteados", len(skipped), "carpetas", len(placements))
}

// Close detiene la vigilancia. Los canarios quedan desplegados (persisten
// entre reinicios), salvo con Ephemeral.
func (s *Sensor) Close() error {
	s.mu.Lock()
	w := s.watcher
	s.watcher = nil
	s.mu.Unlock()
	if w != nil {
		w.Close()
	}
	if !s.cfg.Ephemeral {
		return nil
	}
	s.runMu.Lock()
	defer s.runMu.Unlock()
	return Cleanup(s.cfg.DataDir)
}

// Cleanup borra todos los canarios listados en <dataDir>\canaries.json y
// el estado. Lo usa la desinstalación.
func Cleanup(dataDir string) error {
	p := filepath.Join(dataDir, StateFile)
	st, err := LoadState(p)
	if err != nil {
		return fmt.Errorf("canary: estado ilegible: %w", err)
	}
	var errs []error
	for _, e := range st.Canaries {
		if err := removeCanary(e.Path); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	} else {
		// Quedan los que no se pudieron borrar, para reintentar.
		var left []Entry
		for _, e := range st.Canaries {
			if _, err := os.Lstat(e.Path); err == nil {
				left = append(left, e)
			}
		}
		st.Canaries = left
		_ = SaveState(p, st)
	}
	return errors.Join(errs...)
}

func fileSHA256(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// writeCanary escribe el señuelo y lo marca NOT_CONTENT_INDEXED (el
// indexador no lo abre y no genera ruido).
func writeCanary(p string, content []byte, overwrite bool) error {
	flags := os.O_CREATE | os.O_WRONLY | os.O_EXCL
	if overwrite {
		flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		clearReadOnly(p)
	}
	f, err := os.OpenFile(p, flags, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	return windows.SetFileAttributes(pp, windows.FILE_ATTRIBUTE_ARCHIVE|windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)
}

func clearReadOnly(p string) {
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return
	}
	if a, err := windows.GetFileAttributes(pp); err == nil && a&windows.FILE_ATTRIBUTE_READONLY != 0 {
		_ = windows.SetFileAttributes(pp, a&^windows.FILE_ATTRIBUTE_READONLY)
	}
}

func removeCanary(p string) error {
	clearReadOnly(p)
	err := os.Remove(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
