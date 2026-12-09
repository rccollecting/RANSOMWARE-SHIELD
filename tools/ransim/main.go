//go:build ransimlab

// ransim es el simulador de cifrado SOLO para laboratorio (design §14, §18.8).
//
// Guardas (si falta cualquiera, sale sin tocar nada):
//   - existe C:\ransim-lab.marker
//   - la variable RANSIM_LAB=1
//   - trabaja solo dentro de C:\ransim\ (rechaza enlaces y junctions)
//   - solo cifra archivos que generó él mismo (manifiesto propio)
//
// Cifra con AES-CTR y una clave CONOCIDA: `ransim restore` revierte todo.
// No borra shadow copies ni toca nada del sistema: el escenario de sabotaje
// se hace a mano en una VM con checkpoint (ver README).
//
// Se compila solo con `-tags ransimlab` y nunca va en el instalador.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	markerPath   = `C:\ransim-lab.marker`
	rootDir      = `C:\ransim`
	dataDirName  = "data"
	manifestName = ".ransim-manifest.json"
	noteName     = "LEEME_RANSIM_RESTAURAR.txt"
	encExt       = ".ransim"
)

// Clave conocida y pública a propósito: esto es un simulador, no un cifrador.
var labKey = sha256.Sum256([]byte("ransomware-shield-ransim-lab-key-v1"))

type entry struct {
	Path      string `json:"path"`       // ruta original
	SHA256    string `json:"sha256"`     // hash del original
	IV        string `json:"iv"`         // hex, vacío si no está cifrado
	Encrypted bool   `json:"encrypted"`
}

type manifest struct {
	CreatedAt time.Time `json:"created_at"`
	Files     []entry   `json:"files"`
}

func main() {
	if err := guards(); err != nil {
		fmt.Fprintln(os.Stderr, "ransim: no se ejecuta:", err)
		os.Exit(2)
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "generate":
		fsx := flag.NewFlagSet("generate", flag.ExitOnError)
		n := fsx.Int("files", 400, "cantidad de archivos")
		folders := fsx.Int("folders", 8, "cantidad de carpetas")
		_ = fsx.Parse(os.Args[2:])
		err = generate(*n, *folders)
	case "run":
		fsx := flag.NewFlagSet("run", flag.ExitOnError)
		speed := fsx.String("speed", "fast", "fast o slow")
		_ = fsx.Parse(os.Args[2:])
		err = run(*speed)
	case "restore":
		err = restore()
	case "clean":
		err = clean()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ransim:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `uso: ransim <generate|run|restore|clean>
  generate --files 400 --folders 8   crea archivos propios en C:\ransim\data
  run --speed fast|slow              cifra SOLO esos archivos y deja notas
  restore                            descifra y borra las notas
  clean                              borra C:\ransim\data y el manifiesto`)
}

func guards() error {
	if os.Getenv("RANSIM_LAB") != "1" {
		return errors.New("falta RANSIM_LAB=1")
	}
	if _, err := os.Stat(markerPath); err != nil {
		return fmt.Errorf("falta el marcador %s", markerPath)
	}
	fi, err := os.Lstat(rootDir)
	if err == nil && fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s es un enlace: no se sigue", rootDir)
	}
	return nil
}

// inside verifica que p, ya resuelto, esté dentro de C:\ransim\.
func inside(p string) error {
	abs, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	resolved := abs
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		resolved = r
	}
	root := strings.ToLower(filepath.Clean(rootDir)) + `\`
	if !strings.HasPrefix(strings.ToLower(resolved)+`\`, root) {
		return fmt.Errorf("ruta fuera de %s: %s", rootDir, p)
	}
	return nil
}

func manifestPath() string { return filepath.Join(rootDir, manifestName) }

func loadManifest() (*manifest, error) {
	b, err := os.ReadFile(manifestPath())
	if err != nil {
		return nil, fmt.Errorf("no hay manifiesto: corré generate primero (%w)", err)
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for _, e := range m.Files {
		if err := inside(e.Path); err != nil {
			return nil, fmt.Errorf("manifiesto alterado: %w", err)
		}
	}
	return &m, nil
}

func saveManifest(m *manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(manifestPath(), b, 0o600)
}

func generate(n, folders int) error {
	if n < 1 || n > 20000 || folders < 1 || folders > 200 {
		return errors.New("files entre 1 y 20000, folders entre 1 y 200")
	}
	if _, err := os.Stat(manifestPath()); err == nil {
		return errors.New("ya hay un manifiesto: corré restore y clean antes de generar de nuevo")
	}
	data := filepath.Join(rootDir, dataDirName)
	if err := os.MkdirAll(data, 0o700); err != nil {
		return err
	}
	if err := inside(data); err != nil {
		return err
	}
	exts := []string{".docx", ".xlsx", ".pdf", ".txt", ".jpg"}
	m := &manifest{CreatedAt: time.Now().UTC()}
	for i := 0; i < n; i++ {
		dir := filepath.Join(data, fmt.Sprintf("carpeta-%02d", i%folders))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		p := filepath.Join(dir, fmt.Sprintf("documento-%05d%s", i, exts[i%len(exts)]))
		buf := make([]byte, 4096+(i%8)*1024)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		if err := os.WriteFile(p, buf, 0o600); err != nil {
			return err
		}
		sum := sha256.Sum256(buf)
		m.Files = append(m.Files, entry{Path: p, SHA256: hex.EncodeToString(sum[:])})
	}
	if err := saveManifest(m); err != nil {
		return err
	}
	fmt.Printf("generados %d archivos en %d carpetas bajo %s\n", n, folders, data)
	return nil
}

func xorCTR(iv, in []byte) ([]byte, error) {
	block, err := aes.NewCipher(labKey[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(in))
	cipher.NewCTR(block, iv).XORKeyStream(out, in)
	return out, nil
}

func run(speed string) error {
	m, err := loadManifest()
	if err != nil {
		return err
	}
	delay := time.Duration(0)
	if speed == "slow" {
		delay = 200 * time.Millisecond
	}
	start := time.Now()
	dirs := map[string]bool{}
	count := 0
	for i := range m.Files {
		e := &m.Files[i]
		if e.Encrypted {
			continue
		}
		plain, err := os.ReadFile(e.Path)
		if err != nil {
			return err
		}
		iv := make([]byte, aes.BlockSize)
		if _, err := rand.Read(iv); err != nil {
			return err
		}
		enc, err := xorCTR(iv, plain)
		if err != nil {
			return err
		}
		if err := os.WriteFile(e.Path+encExt, enc, 0o600); err != nil {
			return err
		}
		if err := os.Remove(e.Path); err != nil {
			return err
		}
		e.IV = hex.EncodeToString(iv)
		e.Encrypted = true
		dirs[filepath.Dir(e.Path)] = true
		count++
		if count%50 == 0 {
			if err := saveManifest(m); err != nil {
				return err
			}
		}
		if delay > 0 {
			time.Sleep(delay)
		}
	}
	if err := saveManifest(m); err != nil {
		return err
	}
	for d := range dirs {
		note := "SIMULACRO DE LABORATORIO de Ransomware Shield.\r\nNada se perdió: corré `ransim restore`.\r\n"
		if err := os.WriteFile(filepath.Join(d, noteName), []byte(note), 0o600); err != nil {
			return err
		}
	}
	fmt.Printf("cifrados %d archivos en %s (%s), notas en %d carpetas\n", count, time.Since(start).Round(time.Millisecond), speed, len(dirs))
	return nil
}

func restore() error {
	m, err := loadManifest()
	if err != nil {
		return err
	}
	restored := 0
	for i := range m.Files {
		e := &m.Files[i]
		if !e.Encrypted {
			continue
		}
		enc, err := os.ReadFile(e.Path + encExt)
		if err != nil {
			return err
		}
		iv, err := hex.DecodeString(e.IV)
		if err != nil {
			return err
		}
		plain, err := xorCTR(iv, enc)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(plain)
		if hex.EncodeToString(sum[:]) != e.SHA256 {
			return fmt.Errorf("el hash restaurado de %s no coincide", e.Path)
		}
		if err := os.WriteFile(e.Path, plain, 0o600); err != nil {
			return err
		}
		if err := os.Remove(e.Path + encExt); err != nil {
			return err
		}
		_ = os.Remove(filepath.Join(filepath.Dir(e.Path), noteName))
		e.Encrypted = false
		e.IV = ""
		restored++
	}
	if err := saveManifest(m); err != nil {
		return err
	}
	fmt.Printf("restaurados %d archivos (hash verificado)\n", restored)
	return nil
}

func clean() error {
	data := filepath.Join(rootDir, dataDirName)
	if err := inside(data); err != nil {
		return err
	}
	if m, err := loadManifest(); err == nil {
		for _, e := range m.Files {
			if e.Encrypted {
				return errors.New("hay archivos cifrados: corré restore antes de clean")
			}
		}
	}
	if err := os.RemoveAll(data); err != nil {
		return err
	}
	_ = os.Remove(manifestPath())
	fmt.Println("limpio:", data)
	return nil
}
