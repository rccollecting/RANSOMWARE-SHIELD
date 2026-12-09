//go:build windows

package svc

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	wsvc "golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

// DACL de los servicios (design §4.7).
//
// HardenedServiceSDDL: SYSTEM tiene todo. Administrators puede consultar,
// arrancar y LEER y CAMBIAR la DACL (READ_CONTROL|WRITE_DAC), pero no
// parar, pausar, reconfigurar ni borrar: `shield-agent uninstall` primero
// restaura DefaultServiceSDDL y después para y borra. Usuarios interactivos
// y servicios: solo consultar. No es una barrera contra un administrador
// (puede restaurar la DACL), sí contra un `sc stop` o un `net stop` directo.
const (
	HardenedServiceSDDL = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLORCWD;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)"
	DefaultServiceSDDL  = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
)

// Spec describe un servicio a crear.
type Spec struct {
	Name        string
	DisplayName string
	Description string
	ExePath     string
	Args        []string
}

func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("conectar al SCM (¿consola como administrador?): %w", err)
	}
	return m, nil
}

func openService(m *mgr.Mgr, name string, access uint32) (*mgr.Service, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m.Handle, p, access)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: h}, nil
}

// Exists informa si el servicio existe.
func Exists(name string) (bool, error) {
	m, err := connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	s, err := openService(m, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_ = s.Close()
	return true, nil
}

// Create crea el servicio LocalSystem con arranque automático y acciones
// de recuperación del SCM (reinicio a los 5 s, 5 s y 30 s; también ante
// salidas con error, no solo crashes).
func Create(sp Spec) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(sp.Name, sp.ExePath, mgr.Config{
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		DisplayName:      sp.DisplayName,
		Description:      sp.Description,
		ServiceStartName: "LocalSystem",
	}, sp.Args...)
	if err != nil {
		return fmt.Errorf("crear el servicio %s: %w", sp.Name, err)
	}
	defer s.Close()
	actions := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}
	if err := s.SetRecoveryActions(actions, 24*60*60); err != nil {
		return fmt.Errorf("acciones de recuperación de %s: %w", sp.Name, err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("recuperación ante fallas de %s: %w", sp.Name, err)
	}
	return nil
}

// SetSDDL cambia la DACL del servicio. Solo pide READ_CONTROL|WRITE_DAC,
// lo único que Administrators conserva con la DACL endurecida.
func SetSDDL(name, sddl string) error {
	dacl, err := daclFromSDDL(sddl)
	if err != nil {
		return err
	}
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openService(m, name, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return fmt.Errorf("abrir %s para cambiar su DACL: %w", name, err)
	}
	defer s.Close()
	if err := windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("DACL de %s: %w", name, err)
	}
	return nil
}

// Harden aplica la DACL que niega STOP a quien no sea SYSTEM.
func Harden(name string) error { return SetSDDL(name, HardenedServiceSDDL) }

// RestoreDACL vuelve a la DACL por defecto (para desinstalar).
func RestoreDACL(name string) error { return SetSDDL(name, DefaultServiceSDDL) }

// Start arranca el servicio (si ya corre no es error).
func Start(name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openService(m, name, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

// Stop para el servicio y espera hasta timeout a que quede detenido.
func Stop(name string, timeout time.Duration) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openService(m, name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("abrir %s para pararlo: %w", name, err)
	}
	defer s.Close()
	if _, err := s.Control(wsvc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("parar %s: %w", name, err)
	}
	deadline := time.Now().Add(timeout)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == wsvc.Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s no se detuvo en %s", name, timeout)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// Delete borra el servicio (si no existe no es error).
func Delete(name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openService(m, name, windows.DELETE)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("abrir %s para borrarlo: %w", name, err)
	}
	defer s.Close()
	if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return err
	}
	return nil
}

// State devuelve el estado del servicio en el formato de
// ports.ServiceController.
func State(name string) (string, error) {
	m, err := connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := openService(m, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "missing", nil
	}
	if err != nil {
		return "", err
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return "", err
	}
	return stateName(st.State), nil
}

func stateName(s wsvc.State) string {
	switch s {
	case wsvc.Stopped:
		return "stopped"
	case wsvc.StartPending:
		return "start_pending"
	case wsvc.StopPending:
		return "stop_pending"
	case wsvc.Running:
		return "running"
	case wsvc.ContinuePending:
		return "continue_pending"
	case wsvc.PausePending:
		return "pause_pending"
	case wsvc.Paused:
		return "paused"
	default:
		return fmt.Sprintf("state_%d", s)
	}
}

// SCM implementa ports.ServiceController con el SCM real.
type SCM struct{}

var _ ports.ServiceController = SCM{}

// State implementa ports.ServiceController.
func (SCM) State(name string) (string, error) { return State(name) }

// Start implementa ports.ServiceController.
func (SCM) Start(name string) error { return Start(name) }
