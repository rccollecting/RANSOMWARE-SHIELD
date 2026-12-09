package canary

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// StateFile es el nombre del estado dentro de DataDir.
const StateFile = "canaries.json"

// Entry es un canario desplegado.
type Entry struct {
	Path     string    `json:"path"`
	Dir      string    `json:"dir"`
	Kind     string    `json:"kind"`
	Location string    `json:"location"`
	Share    bool      `json:"share,omitempty"`
	SHA256   string    `json:"sha256"`
	Seed     uint64    `json:"seed"`
	Period   int64     `json:"period"`
	Created  time.Time `json:"created"`
	// Retiring marca un canario que el agente está por borrar (rotación,
	// carpeta sincronizada, política): si el agente muere en el medio, el
	// próximo arranque termina de borrarlo sin disparar.
	Retiring bool `json:"retiring,omitempty"`
}

// State es lo que se guarda en <DataDir>\canaries.json.
type State struct {
	Version  int      `json:"version"`
	Secret   string   `json:"secret"`
	Canaries []Entry  `json:"canaries"`
	Skipped  []string `json:"skipped,omitempty"`
}

// SecretBytes devuelve el secreto de nombres (creándolo si falta).
func (s *State) SecretBytes() []byte {
	if b, err := hex.DecodeString(s.Secret); err == nil && len(b) >= 16 {
		return b
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand no falla en Windows
	}
	s.Secret = hex.EncodeToString(b)
	return b
}

// LoadState lee el estado; si no existe devuelve uno vacío.
func LoadState(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{Version: 1}, nil
	}
	if err != nil {
		return State{Version: 1}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{Version: 1}, err
	}
	if s.Version == 0 {
		s.Version = 1
	}
	return s, nil
}

// SaveState escribe el estado de forma atómica (archivo temporal + rename).
func SaveState(path string, s State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
