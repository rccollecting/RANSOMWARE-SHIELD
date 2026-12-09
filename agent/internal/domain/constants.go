package domain

import (
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Constantes embebidas en el binario. La política NO las puede cambiar.
const (
	// ShadowOnlyBuild marca el build de la Entrega 1: no hay ejecutor, el
	// modo efectivo es SIEMPRE sombra y toda acción sale con would_have=true.
	ShadowOnlyBuild = true

	// E1Mode es el modo efectivo del build E1.
	E1Mode = shieldv1.ModeShadow

	// MediumThreshold es el piso de Medium (risk-scoring: constante
	// embebida que la política no mueve).
	MediumThreshold = 40

	// HysteresisMargin y HysteresisHold: bajar de nivel exige
	// score < umbral − 10 durante 120 s (design §4.3).
	HysteresisMargin = 10
	HysteresisHold   = 120 * time.Second

	// EnvelopeClockSkew es la tolerancia de reloj de los sobres firmados
	// (±5 min, corregida con server_time del heartbeat).
	EnvelopeClockSkew = 5 * time.Minute

	// EvidenceWindow es la ventana del máximo de score local que usa la
	// regla C1 de E2 ("aislar solo con evidencia local").
	EvidenceWindow = 24 * time.Hour

	// MaxSignalsInWindow acota la memoria del motor ante un sensor ruidoso.
	// Con noisy-OR, pasado este número el tipo ya está saturado en su tope.
	MaxSignalsInWindow = 10000

	// Valores de respaldo si la política trae decaimiento o umbrales en
	// cero (no debería pasar: la política siempre pasa por policyguard).
	defaultHalfLife = 60 * time.Second
	defaultWindow   = 300 * time.Second
)

// AuditCommandRejected se audita cuando llega un sobre de comando: E1 no
// tiene ejecutor y un kind o tipo desconocido (por ejemplo "update") se
// rechaza siempre (§18.6).
const AuditCommandRejected shieldv1.AuditKind = "command_rejected"
