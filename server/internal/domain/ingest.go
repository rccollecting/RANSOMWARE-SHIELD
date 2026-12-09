package domain

// Audit actions of the event ingest.
const (
	// ActionIngestMismatch marks an event whose payload names a tenant or
	// agent other than the credential it arrived with.
	ActionIngestMismatch = "ingest_attribution_mismatch"
	// ActionIngestDeadLetter marks a message given up on after its last delivery.
	ActionIngestDeadLetter = "ingest_dead_letter"
)

// DeadLetter is a message the consumer gave up on after its last delivery.
type DeadLetter struct {
	Subject    string
	MsgID      string
	Deliveries int
	Cause      string
	Payload    []byte
}
