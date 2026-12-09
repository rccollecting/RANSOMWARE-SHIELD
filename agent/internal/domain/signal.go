package domain

import (
	"time"
	"unicode/utf8"
)

// SignalType names a kind of evidence a sensor can emit.
type SignalType string

// Signal types (design 4.2 and 4.3).
const (
	CanaryModified         SignalType = "canary_modified"
	ShadowCopyDeleteCmd    SignalType = "shadow_copy_delete_cmd"
	BackupCatalogDeleteCmd SignalType = "backup_catalog_delete_cmd"
	BcdeditRecoveryOff     SignalType = "bcdedit_recovery_disabled"
	ShadowCopyCountDrop    SignalType = "shadow_copy_count_drop"
	ExtensionChangeBurst   SignalType = "extension_change_burst"
	MassFileModification   SignalType = "mass_file_modification"
	RansomNoteCreated      SignalType = "ransom_note_created"
	DefenderDetection      SignalType = "defender_detection"
	DefenderCFABlock       SignalType = "defender_cfa_block"
	DefenderTamper         SignalType = "defender_tamper"
	BackupServiceStopped   SignalType = "backup_service_stopped"
	AgentTamper            SignalType = "agent_tamper"
	IntelHashMatch         SignalType = "intel_hash_match"
	// SensorDegraded: a sensor lost fidelity (for example ETW path-map eviction
	// under a create flood). Weak on its own; never reaches High alone.
	SensorDegraded SignalType = "sensor_degraded"
	// DefenseEvasion: tampering with logs or other defences (event log clearing).
	DefenseEvasion SignalType = "defense_evasion"
)

// Family groups signal types that witness the same behavior. Corroboration
// counts families, not types: two types of one family are one witness.
type Family string

// Signal families. The mapping is fixed in code, not carried by the policy.
const (
	FamilyFileActivity Family = "file_activity"
	FamilyRansomNote   Family = "ransom_note"
	FamilySabotage     Family = "sabotage"
	FamilyDefender     Family = "defender"
	FamilyIntel        Family = "intel"
	FamilyTamper       Family = "tamper"
	FamilyCanary       Family = "canary"
)

// Family returns the family of t. An unknown type is its own family, so it
// can never borrow corroboration from another one.
func (t SignalType) Family() Family {
	switch t {
	case MassFileModification, ExtensionChangeBurst:
		return FamilyFileActivity
	case RansomNoteCreated:
		return FamilyRansomNote
	case ShadowCopyDeleteCmd, BackupCatalogDeleteCmd, BcdeditRecoveryOff,
		ShadowCopyCountDrop, BackupServiceStopped, DefenderTamper, DefenseEvasion:
		return FamilySabotage
	case DefenderDetection, DefenderCFABlock:
		return FamilyDefender
	case IntelHashMatch:
		return FamilyIntel
	case AgentTamper, SensorDegraded:
		return FamilyTamper
	case CanaryModified:
		return FamilyCanary
	}
	return Family(t)
}

// Signal is one normalized observation from a sensor.
type Signal struct {
	Type SignalType
	At   time.Time
	// PID is the attributed process, or 0 when there is no attribution.
	PID uint32
	// Image is the attributed process image name or path, used to protect
	// critical system processes from being killed.
	Image string
	// Allowed is set by the enricher when the process is allowlisted. Such a
	// signal contributes p = 0.
	Allowed bool
	// Severity and Confidence override the default weight when non-zero, for
	// variants such as Defender's ransomware family versus other detections.
	Severity   float64
	Confidence float64
	// Evidence is optional bounded context for the report (for example the
	// operation count and folder count of a file burst). Build it with
	// NewEvidence so it stays within the bounds below.
	Evidence map[string]string
}

// Evidence bounds: a sensor cannot inflate events with unbounded context.
const (
	MaxEvidenceKeys     = 8
	MaxEvidenceKeyLen   = 32
	MaxEvidenceValueLen = 128
)

// NewEvidence builds a bounded evidence map from key, value pairs. Extra keys
// beyond MaxEvidenceKeys are dropped and long keys or values truncated. It
// returns nil for no pairs or an odd number of arguments.
func NewEvidence(kv ...string) map[string]string {
	if len(kv) == 0 || len(kv)%2 != 0 {
		return nil
	}
	out := make(map[string]string, min(len(kv)/2, MaxEvidenceKeys))
	for i := 0; i < len(kv) && len(out) < MaxEvidenceKeys; i += 2 {
		out[truncate(kv[i], MaxEvidenceKeyLen)] = truncate(kv[i+1], MaxEvidenceValueLen)
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
