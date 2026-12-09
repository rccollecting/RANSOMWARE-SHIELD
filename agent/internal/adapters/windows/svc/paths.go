//go:build windows

// Package svc tiene lo específico de Windows del agente fuera de los
// sensores (design §4.7): rutas, ACL de carpetas, servicios ShieldAgent y
// ShieldWatchdog (LocalSystem, recuperación del SCM, DACL que niega STOP a
// quien no sea SYSTEM), vigilancia cruzada por SCM y datos del equipo.
//
// No contiene nada que mate procesos ni toque WFP (E1: solo sombra).
package svc

import (
	"os"
	"path/filepath"
)

// Nombres de archivos y carpetas.
const (
	ProductDir     = "RansomwareShield"
	AgentExe       = "shield-agent.exe"
	WatchdogExe    = "shield-watchdog.exe"
	DBFile         = "agent.db"
	LogsDirName    = "logs"
	UninstallMark  = "uninstalling"
	DefaultDataDir = `C:\ProgramData\RansomwareShield`
	DefaultBinDir  = `C:\Program Files\RansomwareShield`
)

// DataDir es C:\ProgramData\RansomwareShield.
func DataDir() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, ProductDir)
	}
	return DefaultDataDir
}

// BinDir es C:\Program Files\RansomwareShield.
func BinDir() string {
	if pf := os.Getenv("ProgramW6432"); pf != "" {
		return filepath.Join(pf, ProductDir)
	}
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		return filepath.Join(pf, ProductDir)
	}
	return DefaultBinDir
}

// DBPath es la base bbolt del agente.
func DBPath(dataDir string) string { return filepath.Join(dataDir, DBFile) }

// LogsDir es la carpeta de logs.
func LogsDir(dataDir string) string { return filepath.Join(dataDir, LogsDirName) }

// MarkerPath es la marca de desinstalación: mientras exista, ninguno de los
// dos servicios reinicia al otro. Solo SYSTEM y Administrators pueden
// crearla (ACL de la carpeta de datos).
func MarkerPath(dataDir string) string { return filepath.Join(dataDir, UninstallMark) }

// Uninstalling devuelve una función que informa si existe la marca.
func Uninstalling(dataDir string) func() bool {
	p := MarkerPath(dataDir)
	return func() bool {
		_, err := os.Stat(p)
		return err == nil
	}
}
