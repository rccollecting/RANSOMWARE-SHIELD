package domain

// Weight is the default scoring weight of one signal type. P is Severity x
// Confidence; Cap bounds the combined contribution of the whole type, which
// is the corroboration rule (design 4.3).
type Weight struct {
	Severity   float64
	Confidence float64
	Cap        float64
}

// P returns the probability contribution of one signal.
func (w Weight) P() float64 { return w.Severity * w.Confidence }

// DefaultWeights returns a fresh copy of the default weight table. The values
// travel in the policy and are calibrated in shadow mode.
func DefaultWeights() map[SignalType]Weight {
	return map[SignalType]Weight{
		CanaryModified:         {Severity: 1.0, Confidence: 1.0, Cap: 1.0}, // direct trigger, uncapped
		ShadowCopyDeleteCmd:    {Severity: 0.9, Confidence: 0.8, Cap: 0.80},
		BackupCatalogDeleteCmd: {Severity: 0.9, Confidence: 0.8, Cap: 0.80},
		BcdeditRecoveryOff:     {Severity: 0.8, Confidence: 0.8, Cap: 0.70},
		ShadowCopyCountDrop:    {Severity: 0.8, Confidence: 0.7, Cap: 0.70},
		ExtensionChangeBurst:   {Severity: 0.9, Confidence: 0.7, Cap: 0.80},
		MassFileModification:   {Severity: 0.8, Confidence: 0.6, Cap: 0.75},
		RansomNoteCreated:      {Severity: 0.8, Confidence: 0.7, Cap: 0.70},
		DefenderDetection:      {Severity: 0.9, Confidence: 0.8, Cap: 0.80},
		DefenderCFABlock:       {Severity: 0.7, Confidence: 0.6, Cap: 0.70},
		DefenderTamper:         {Severity: 0.7, Confidence: 0.6, Cap: 0.60},
		BackupServiceStopped:   {Severity: 0.6, Confidence: 0.6, Cap: 0.60},
		AgentTamper:            {Severity: 0.7, Confidence: 0.7, Cap: 0.60},
		IntelHashMatch:         {Severity: 0.9, Confidence: 0.85, Cap: 0.85},
		SensorDegraded:         {Severity: 0.3, Confidence: 0.5, Cap: 0.30},
		DefenseEvasion:         {Severity: 0.7, Confidence: 0.6, Cap: 0.60},
	}
}
