package domain

// DefaultCanaryLocations is the default canary placement as a set of tokens,
// not paths. The canary sensor resolves them on the host: Documents, Desktop
// and Pictures of every local user profile, the public Documents folder, the
// roots of non-system fixed drives and the shares this host serves. Folders
// synced with a cloud service are excluded by the sensor, not listed here.
func DefaultCanaryLocations() []string {
	return []string{
		"{USER_DOCUMENTS}", "{USER_DESKTOP}", "{USER_PICTURES}",
		"{PUBLIC_DOCUMENTS}", "{FIXED_DRIVE_ROOTS}", "{SMB_SHARES}",
	}
}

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
		Canaries:         DefaultCanaryLocations(),
		HeartbeatSeconds: 15,
	}
	for typ, w := range cfg.Weights {
		d.Weights[string(typ)] = w.Cap
	}
	return d
}
