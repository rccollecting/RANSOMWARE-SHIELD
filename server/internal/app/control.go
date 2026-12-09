package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/domain"
)

const (
	maxHeartbeatBytes = 64 << 10
	maxSensors        = 64
	hbSubjectTokens   = 2 // hb.<agent>
	policyKind        = "policy"
)

// PolicyState is the current signed policy of a tenant. Envelope is nil when
// the tenant has no signed policy yet.
type PolicyState struct {
	Version         int64
	KillswitchEpoch int64
	Envelope        []byte
}

// ControlStore is what the request/reply endpoints read and write.
type ControlStore interface {
	// RecordHeartbeat marks the agent seen at the given time, stores the policy
	// version it applied and clears "sin contacto". It returns
	// domain.ErrNotFound for an agent that is not a host of the tenant.
	RecordHeartbeat(ctx context.Context, tenant, agent string, hb contracts.Heartbeat, at time.Time) error
	CurrentPolicy(ctx context.Context, tenant string) (PolicyState, error)
}

// Heartbeats answers hb.<agent>. The tenant is the NATS account of the
// request and the agent is the subject token; the payload cannot name either.
type Heartbeats struct {
	Store     ControlStore
	Now       func() time.Time
	ServerIPs []string
}

// Handle returns the reply bytes: a HeartbeatReply, or a contracts.Error.
func (h *Heartbeats) Handle(ctx context.Context, tenant, subject string, data []byte) []byte {
	tokens := strings.Split(subject, ".")
	if len(tokens) != hbSubjectTokens || tokens[0] != "hb" || !domain.ValidUUID(tokens[1]) {
		return errorReply("invalid", "bad subject")
	}
	var hb contracts.Heartbeat
	if len(data) > maxHeartbeatBytes || !decodeStrict(data, &hb) || len(hb.Sensors) > maxSensors || hb.PolicyVersion < 0 {
		return errorReply("invalid", "bad heartbeat")
	}
	now := h.Now()
	switch err := h.Store.RecordHeartbeat(ctx, tenant, tokens[1], hb, now); {
	case errors.Is(err, domain.ErrNotFound):
		return errorReply("unknown_agent", "agent is not enrolled")
	case err != nil:
		return errorReply("unavailable", "try again")
	}
	st, err := h.Store.CurrentPolicy(ctx, tenant)
	if err != nil {
		return errorReply("unavailable", "try again")
	}
	pending := int32(0) // commands arrive with the response slices
	ips := h.ServerIPs
	return mustJSON(contracts.HeartbeatReply{
		ServerTime: now, PolicyVersion: st.Version, KillswitchEpoch: st.KillswitchEpoch, PendingCmds: &pending, ServerIps: &ips,
	})
}

// PolicyServer answers rpc.policy.get.
type PolicyServer struct{ Store ControlStore }

// Handle returns the signed envelope of the current policy of the tenant of
// the request, or a contracts.Error. An envelope that is not a policy of that
// tenant is never served, whatever the database holds.
func (p *PolicyServer) Handle(ctx context.Context, tenant string) []byte {
	st, err := p.Store.CurrentPolicy(ctx, tenant)
	switch {
	case err != nil:
		return errorReply("unavailable", "try again")
	case st.Envelope == nil:
		return errorReply("no_policy", "no signed policy yet")
	case !envelopeIsPolicyOf(st.Envelope, tenant):
		return errorReply("policy_unavailable", "stored policy is not valid for this tenant")
	}
	return st.Envelope
}

// envelopeIsPolicyOf checks the signed payload names the tenant and kind. The
// signature itself is the agent's to verify.
func envelopeIsPolicyOf(envelope []byte, tenant string) bool {
	var env struct {
		Payload []byte `json:"payload"`
	}
	var p struct {
		Kind     string `json:"kind"`
		TenantID string `json:"tenant_id"`
	}
	if json.Unmarshal(envelope, &env) != nil || json.Unmarshal(env.Payload, &p) != nil {
		return false
	}
	return p.Kind == policyKind && p.TenantID == tenant
}

func decodeStrict(data []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && errors.Is(dec.Decode(&struct{}{}), io.EOF)
}

func errorReply(code, msg string) []byte { return mustJSON(contracts.Error{Code: code, Message: msg}) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // the reply types cannot fail to marshal
	}
	return b
}

// ParseIPList parses a comma separated list of IP addresses.
func ParseIPList(s string) ([]string, error) {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		if net.ParseIP(f) == nil {
			return nil, fmt.Errorf("not an IP address: %q", f)
		}
		out = append(out, f)
	}
	return out, nil
}
