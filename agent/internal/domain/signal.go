package domain

import "time"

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
		ShadowCopyCountDrop, BackupServiceStopped, DefenderTamper:
		return FamilySabotage
	case DefenderDetection, DefenderCFABlock:
		return FamilyDefender
	case IntelHashMatch:
		return FamilyIntel
	case AgentTamper:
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
}
