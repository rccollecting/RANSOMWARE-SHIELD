//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// ServiceName es el nombre del servicio de Windows.
const ServiceName = "ShieldControlPlane"

// runAsServiceIfNeeded atiende al SCM cuando el proceso arrancó como servicio.
func runAsServiceIfNeeded(args []string) (bool, int) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, 0
	}
	envFile, rest, err := parseGlobal(args)
	if err != nil || len(rest) == 0 {
		return true, 2
	}
	if err := svc.Run(ServiceName, &service{envFile: envFile, mode: rest[0]}); err != nil {
		return true, 1
	}
	return true, 0
}

type service struct {
	envFile string
	mode    string
}

// Execute implementa svc.Handler: corre `all` hasta que el SCM pide parar.
func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		// Sin consola: si SHIELD_LOG_FILE no está, los logs van a
		// shieldd.log junto al archivo de entorno.
		if os.Getenv("SHIELD_LOG_FILE") == "" && s.envFile != "" {
			_ = os.Setenv("SHIELD_LOG_FILE", filepath.Join(filepath.Dir(s.envFile), "shieldd.log"))
		}
		done <- serve(ctx, s.envFile, s.mode, io.Discard)
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(30 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func cmdService(envFile string, args []string, stdout io.Writer) error {
	if len(args) != 1 {
		return fmt.Errorf("uso: shieldd [--env-file <ruta>] service install|uninstall|start|stop: %w", errUsage)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("no se pudo conectar al administrador de servicios (¿consola como administrador?): %w", err)
	}
	defer m.Disconnect()
	switch args[0] {
	case "install":
		if envFile == "" {
			return fmt.Errorf("service install exige --env-file (el servicio no hereda tu entorno): %w", errUsage)
		}
		abs, err := filepath.Abs(envFile)
		if err != nil {
			return err
		}
		if _, err := os.Stat(abs); err != nil {
			return fmt.Errorf("--env-file: %w", err)
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if s, err := m.OpenService(ServiceName); err == nil {
			s.Close()
			return fmt.Errorf("el servicio %s ya existe", ServiceName)
		}
		s, err := m.CreateService(ServiceName, exe, mgr.Config{
			DisplayName:  "Ransomware Shield - plano de control",
			Description:  "API, canal de agentes y worker de Ransomware Shield (shieldd all)",
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
		}, "--env-file", abs, "all")
		if err != nil {
			return fmt.Errorf("no se pudo crear el servicio: %w", err)
		}
		defer s.Close()
		err = s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		}, 24*60*60)
		if err != nil {
			return fmt.Errorf("servicio creado, pero no se pudo configurar el reinicio automático: %w", err)
		}
		fmt.Fprintf(stdout, "Servicio %s instalado (inicio automático, reinicio ante fallas): %s --env-file %s all\n", ServiceName, exe, abs)
		return nil
	case "uninstall":
		s, err := m.OpenService(ServiceName)
		if err != nil {
			return fmt.Errorf("el servicio %s no existe", ServiceName)
		}
		defer s.Close()
		_, _ = s.Control(svc.Stop)
		if err := s.Delete(); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Servicio %s desinstalado.\n", ServiceName)
		return nil
	case "start":
		s, err := m.OpenService(ServiceName)
		if err != nil {
			return fmt.Errorf("el servicio %s no existe", ServiceName)
		}
		defer s.Close()
		if err := s.Start(); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Servicio %s iniciado.\n", ServiceName)
		return nil
	case "stop":
		s, err := m.OpenService(ServiceName)
		if err != nil {
			return fmt.Errorf("el servicio %s no existe", ServiceName)
		}
		defer s.Close()
		st, err := s.Control(svc.Stop)
		if err != nil {
			return err
		}
		deadline := time.Now().Add(40 * time.Second)
		for st.State != svc.Stopped {
			if time.Now().After(deadline) {
				return errors.New("el servicio no se detuvo a tiempo")
			}
			time.Sleep(500 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				return err
			}
		}
		fmt.Fprintf(stdout, "Servicio %s detenido.\n", ServiceName)
		return nil
	}
	return fmt.Errorf("acción de servicio desconocida %q: %w", args[0], errUsage)
}
