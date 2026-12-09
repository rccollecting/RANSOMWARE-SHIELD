//go:build windows

package svc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestSCMRoundTrip crea un servicio descartable en el SCM real, lo endurece,
// comprueba que un administrador (no SYSTEM) ya no puede pararlo ni
// borrarlo, restaura la DACL y lo borra. Modifica el equipo, así que solo
// corre con SHIELD_SCM_TEST=1 en una consola elevada.
func TestSCMRoundTrip(t *testing.T) {
	if os.Getenv("SHIELD_SCM_TEST") != "1" {
		t.Skip("SHIELD_SCM_TEST=1 para correr contra el SCM real")
	}
	if !IsElevated() {
		t.Skip("requiere administrador")
	}
	name := fmt.Sprintf("ShieldTestSvc%d", os.Getpid())
	exe := filepath.Join(t.TempDir(), "no-existe.exe")
	if err := Create(Spec{Name: name, DisplayName: "Shield test", Description: "servicio descartable de test", ExePath: exe}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = RestoreDACL(name)
		_ = Delete(name)
	})
	if ok, err := Exists(name); err != nil || !ok {
		t.Fatalf("Exists: %v %v", ok, err)
	}
	if st, err := State(name); err != nil || st != "stopped" {
		t.Fatalf("State: %q %v", st, err)
	}

	// Recuperación configurada.
	m, err := connect()
	if err != nil {
		t.Fatal(err)
	}
	s, err := openService(m, name, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		t.Fatal(err)
	}
	acts, err := s.RecoveryActions()
	_ = s.Close()
	_ = m.Disconnect()
	if err != nil || len(acts) != 3 || acts[0].Delay != 5*time.Second || acts[2].Delay != 30*time.Second {
		t.Fatalf("acciones de recuperación: %+v %v", acts, err)
	}

	if err := Harden(name); err != nil {
		t.Fatal(err)
	}
	for _, access := range []uint32{windows.SERVICE_STOP, windows.DELETE, windows.SERVICE_CHANGE_CONFIG} {
		m, _ := connect()
		s, err := openService(m, name, access)
		if err == nil {
			_ = s.Close()
			_ = m.Disconnect()
			t.Fatalf("con la DACL endurecida un administrador no debería obtener el acceso %#x", access)
		}
		_ = m.Disconnect()
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatalf("esperaba acceso denegado para %#x: %v", access, err)
		}
	}
	if err := Delete(name); err == nil {
		t.Fatal("Delete debía fallar con la DACL endurecida")
	}
	// State sigue funcionando (SERVICE_QUERY_STATUS) para status y watchdog.
	if st, err := State(name); err != nil || st != "stopped" {
		t.Fatalf("State endurecido: %q %v", st, err)
	}

	if err := RestoreDACL(name); err != nil {
		t.Fatal(err)
	}
	if err := Stop(name, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := Delete(name); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		ok, err := Exists(name)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("el servicio no se borró")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
