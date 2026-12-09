package domain

// DefaultPolicyDoc is the policy embedded in the binary: shadow mode, no
// automatic response, design default thresholds and decay. It is what the
// agent runs on before the first policy and after a rejected one.
func DefaultPolicyDoc() PolicyDoc {
	cfg := DefaultConfig()
	d := PolicyDoc{
		Mode:             modeShadow,
		Thresholds:       PolicyThresholds{Medium: MediumThreshold, High: cfg.High, Critical: cfg.Critical},
		Weights:          make(map[string]float64, len(cfg.Weights)),
		Decay:            PolicyDecay{HalfLifeSeconds: int(cfg.HalfLife.Seconds()), WindowSeconds: int(cfg.Window.Seconds())},
		Canaries:         []string{`C:\Users\Public\Documents`},
		HeartbeatSeconds: 15,
	}
	for typ, w := range cfg.Weights {
		d.Weights[string(typ)] = w.Cap
	}
	return d
}
