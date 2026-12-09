// Package ports define las interfaces entre el núcleo del agente y sus
// adaptadores (design §12). El dominio y la app solo conocen estos puertos.
package ports

import (
	"context"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// SignalSource es un sensor. Run bloquea hasta que ctx se cancela y manda
// señales "crudas" a out: Type, TS, PID, Path y Detail. Severity, Confidence
// y P los completa el motor de score con los pesos de la política; Image,
// ImageSHA256, Signer y Allowed los completa el enriquecedor.
// Detail["variant"] elige la variante de peso (por ejemplo "other" para
// defender_detection o "audit" para defender_cfa_block).
type SignalSource interface {
	Name() string
	Run(ctx context.Context, out chan<- shieldv1.Signal) error
	// Status devuelve "ok", "starting", "degraded: <motivo>" o "failed: <motivo>".
	Status() string
}

// Enricher completa Image, ImageSHA256 y Signer a partir del PID, con caché.
// Si falta el dato en 300 ms sigue sin él (design §4.1).
type Enricher interface {
	Enrich(ctx context.Context, s *shieldv1.Signal)
}

// SignerInfo es el resultado de verificar Authenticode de un binario.
type SignerInfo struct {
	Verified bool
	Subject  string // por ejemplo "CN=Microsoft Windows, O=Microsoft Corporation, ..."
}

// PolicyView da a los sensores la parte de la política que necesitan.
// Se llama en cada uso: la política puede cambiar en caliente.
type PolicyView interface {
	Canaries() shieldv1.CanaryPolicy
}

// EventSink publica eventos del agente. Lo respalda el outbox local.
type EventSink interface {
	Publish(ctx context.Context, e shieldv1.AgentEvent) error
}

// Clock permite tests deterministas.
type Clock interface {
	Now() time.Time
}

// SystemClock es el reloj real.
type SystemClock struct{}

// Now devuelve la hora actual.
func (SystemClock) Now() time.Time { return time.Now() }
