// Package sensors arma los sensores Windows del agente (design §4.2).
//
// Contrato con el núcleo del agente: el núcleo llama a Build una vez al
// arrancar el servicio y corre cada SignalSource en su goroutine.
package sensors

import (
	"log/slog"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

// Config es lo que el núcleo le pasa a los sensores.
type Config struct {
	// DataDir es C:\ProgramData\RansomwareShield (estado de canarios, etc.).
	DataDir string
	// Policy da la configuración de canarios vigente.
	Policy ports.PolicyView
	// Logger estructurado del agente.
	Logger *slog.Logger
	// OwnPID es el PID del agente: sus propias operaciones no disparan señal.
	OwnPID uint32
}

// Result agrupa lo que devuelve Build.
type Result struct {
	Sources  []ports.SignalSource
	Enricher ports.Enricher
	// SkippedCanaryLocations informa ubicaciones salteadas por estar dentro
	// de carpetas sincronizadas (se reporta en el heartbeat).
	SkippedCanaryLocations func() []string
	// Close libera sesiones ETW, suscripciones y canarios temporales.
	Close func() error
}
