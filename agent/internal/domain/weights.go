package domain

import "github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"

// canaryWeight es fijo: el disparo directo del canario (score 100) no es
// configurable por política (§18.2). El tipo no tiene tope.
var canaryWeight = shieldv1.Weight{Severity: 1, Confidence: 1, Cap: 1}

// embeddedWeights son los pesos por defecto compilados en el binario. Se
// usan si la política no trae el peso de un tipo: es más protector que
// ignorar la señal.
var embeddedWeights = shieldv1.DefaultPolicy().Weights

// WeightFor devuelve el peso de una señal. Orden: variante de la política
// (tipo:variante), tipo base de la política, variante embebida, tipo base
// embebido. ok=false para tipos desconocidos (la señal no suma).
func WeightFor(p shieldv1.Policy, t shieldv1.SignalType, variant string) (shieldv1.Weight, bool) {
	if t == shieldv1.SigCanaryModified {
		return canaryWeight, true
	}
	if !t.Known() {
		return shieldv1.Weight{}, false
	}
	for _, ws := range []map[string]shieldv1.Weight{p.Weights, embeddedWeights} {
		if variant != "" {
			if w, ok := ws[shieldv1.WeightKey(t, variant)]; ok {
				return w, true
			}
		}
		if w, ok := ws[string(t)]; ok {
			return w, true
		}
	}
	return shieldv1.Weight{}, false
}

// CapFor devuelve el tope del tipo (regla de corroboración). El tope es por
// tipo, no por variante: se toma el del tipo base. El canario no tiene tope.
func CapFor(p shieldv1.Policy, t shieldv1.SignalType) float64 {
	if t == shieldv1.SigCanaryModified {
		return 1
	}
	if w, ok := p.Weights[string(t)]; ok {
		return w.Cap
	}
	if w, ok := embeddedWeights[string(t)]; ok {
		return w.Cap
	}
	return 0
}
