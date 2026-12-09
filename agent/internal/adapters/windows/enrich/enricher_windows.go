//go:build windows

package enrich

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WindowsDeps son las dependencias reales.
func WindowsDeps() Deps {
	return Deps{
		ImagePath: ProcessImagePath,
		Stat: func(p string) (int64, int64, error) {
			fi, err := os.Stat(p)
			if err != nil {
				return 0, 0, err
			}
			return fi.Size(), fi.ModTime().UnixNano(), nil
		},
		Hash:   HashFile,
		Signer: VerifySigner,
	}
}

// NewWindows crea el enriquecedor con las dependencias reales.
func NewWindows(cfg Config) *Cache { return New(cfg, WindowsDeps()) }

// ProcessImagePath devuelve la ruta Win32 completa del ejecutable del PID.
func ProcessImagePath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// HashFile calcula el SHA-256 de un archivo.
func HashFile(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Proc es un proceso vivo.
type Proc struct {
	PID  uint32
	PPID uint32
	Exe  string // nombre base
}

// ListProcesses enumera los procesos vivos (Toolhelp32).
func ListProcesses() ([]Proc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []Proc
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out = append(out, Proc{PID: e.ProcessID, PPID: e.ParentProcessID, Exe: windows.UTF16ToString(e.ExeFile[:])})
	}
	return out, nil
}

// PrimeRunning encola el cálculo para todos los procesos ya vivos (al
// iniciar el agente). Devuelve cuántos encoló.
func (c *Cache) PrimeRunning() int {
	ps, err := ListProcesses()
	if err != nil {
		return 0
	}
	n := 0
	for _, p := range ps {
		if p.PID > 4 {
			c.Prime(p.PID, "")
			n++
		}
	}
	return n
}

// FindPIDByImage busca un proceso vivo con esa ruta de imagen. Devuelve 0 si
// no hay ninguno o si hay más de uno (atribución ambigua).
func FindPIDByImage(image string) uint32 {
	if image == "" {
		return 0
	}
	base := image
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	ps, err := ListProcesses()
	if err != nil {
		return 0
	}
	var found uint32
	for _, p := range ps {
		if !strings.EqualFold(p.Exe, base) {
			continue
		}
		full, err := ProcessImagePath(p.PID)
		if err != nil || !strings.EqualFold(full, image) {
			continue
		}
		if found != 0 {
			return 0
		}
		found = p.PID
	}
	return found
}
