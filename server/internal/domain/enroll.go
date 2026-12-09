package domain

import "errors"

// ErrTenantNotProvisioned means the tenant has no signing key, NATS account or
// published policy yet, so no agent can be enrolled into it.
var ErrTenantNotProvisioned = errors.New("tenant not provisioned")

// TenantKeys is the sealed key material of a tenant, as stored. The control
// plane opens it with the master key; the adapter never sees plaintext keys.
type TenantKeys struct {
	SigningKeyEnc  []byte
	NATSAccountJWT string
	NATSSeedEnc    []byte
}

// PolicyVersion is a published policy of a tenant.
type PolicyVersion struct {
	Version int64
	Body    []byte // JSON
}

// EnrollGrant is what a consumed token unlocks. The tenant comes from the
// token row, never from the request.
type EnrollGrant struct {
	TenantID string
	AgentID  string // id of the host row just created
	Keys     TenantKeys
	Policy   PolicyVersion
}

// EnrollIssued is what the enrollment records about the host it just created.
type EnrollIssued struct {
	CertSerial     string
	NATSUserPub    string
	BreakglassHash []byte // sha256 of the per-host break-glass secret
}
