package natsx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"

	contracts "ransomware-shield/contracts/gen/go"

	"ransomware-shield/agent/internal/domain"
)

// Bounds on what the agent sends and accepts. The server enforces its own
// (64 sensors); these keep the agent inside them and cap what a reply or a
// policy fetch can make it hold.
const (
	maxSensors        = 64
	maxSkippedCanary  = 32
	maxSkippedPathLen = 256
	maxServerIPs      = 16
	maxPolicyBytes    = 256 << 10
	maxAuditReason    = 200
)

// SensorState is what one sensor reports in the heartbeat.
type SensorState struct {
	Name string
	OK   bool
	// Degraded counts the sensor_degraded signals since the last heartbeat.
	Degraded int
}

// HeartbeatState is the live state the heartbeat reports.
type HeartbeatState struct {
	Sensors       []SensorState
	SkippedCanary []string
	Isolation     domain.IsolationState
}

// ErrPolicyRejected marks a fetched policy that failed verification or
// guardrails; the last good policy stays in force.
var ErrPolicyRejected = errors.New("natsx: policy rejected")

// Heartbeat sends one heartbeat and handles the reply: validated server
// addresses go to OnServerIPs, and a policy newer than the one in force is
// fetched (a failed fetch is reported, it never fails the heartbeat).
func (c *Channel) Heartbeat(ctx context.Context) (contracts.HeartbeatReply, error) {
	var reply contracts.HeartbeatReply
	doc := c.Policy.Current()
	body, err := json.Marshal(c.heartbeat(doc))
	if err != nil {
		return reply, err
	}
	data, err := c.Bus.Request(ctx, "hb."+c.AgentID, body)
	if err != nil {
		return reply, fmt.Errorf("natsx: heartbeat: %w", err)
	}
	if err := serverError(data); err != nil {
		return reply, err
	}
	if err := json.Unmarshal(data, &reply); err != nil || reply.ServerTime.IsZero() {
		return reply, errors.New("natsx: heartbeat: malformed reply")
	}
	if reply.ServerIps != nil {
		c.applyServerIPs(*reply.ServerIps)
	}
	if reply.PolicyVersion > doc.Version {
		if err := c.FetchPolicy(ctx); err != nil {
			c.report(err)
		}
	}
	return reply, nil
}

func (c *Channel) heartbeat(doc domain.PolicyDoc) contracts.Heartbeat {
	hb := contracts.Heartbeat{AgentVersion: c.Version, PolicyVersion: doc.Version,
		KillswitchEpoch: doc.KillswitchEpoch, Sensors: []contracts.SensorStatus{}}
	if c.State == nil {
		return hb
	}
	st := c.State()
	for _, s := range st.Sensors[:min(len(st.Sensors), maxSensors)] {
		out := contracts.SensorStatus{Name: s.Name, Ok: s.OK}
		if s.Degraded > 0 {
			out.Detail = strPtr(fmt.Sprintf("sensor_degraded=%d", s.Degraded))
		}
		hb.Sensors = append(hb.Sensors, out)
	}
	if len(st.SkippedCanary) > 0 {
		skipped := make([]string, 0, len(st.SkippedCanary))
		for _, p := range st.SkippedCanary[:min(len(st.SkippedCanary), maxSkippedCanary)] {
			skipped = append(skipped, p[:min(len(p), maxSkippedPathLen)])
		}
		hb.SkippedCanaryLocations = &skipped
	}
	if st.Isolation != "" {
		iso := contracts.HeartbeatIsolationState(st.Isolation)
		hb.IsolationState = &iso
	}
	return hb
}

// applyServerIPs hands the server addresses on only when every one is a
// plausible remote host. A partial list could cut the agent off from its own
// server during isolation, so one bad entry rejects them all.
func (c *Channel) applyServerIPs(list []string) {
	if len(list) == 0 {
		return
	}
	if len(list) > maxServerIPs {
		c.rejectIPs(len(list))
		return
	}
	ips := make([]string, 0, len(list))
	for _, s := range list {
		ip := net.ParseIP(s)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			c.rejectIPs(len(list))
			return
		}
		ips = append(ips, ip.String())
	}
	if c.OnServerIPs != nil {
		c.OnServerIPs(ips)
	}
}

func (c *Channel) rejectIPs(n int) {
	c.audit("server_ips_rejected", map[string]string{"count": fmt.Sprint(n)})
}

// FetchPolicy requests the current policy and applies it atomically through
// the policy store, which verifies the signature against the tenant key from
// enrollment, the anti-replay seq and the embedded guardrails. A failure
// leaves the last good policy in force and is audited.
func (c *Channel) FetchPolicy(ctx context.Context) error {
	data, err := c.Bus.Request(ctx, "rpc.policy.get", nil)
	if err != nil {
		return fmt.Errorf("natsx: policy request: %w", err)
	}
	if err := serverError(data); err != nil {
		return err
	}
	if len(data) > maxPolicyBytes {
		return c.rejectPolicy(errors.New("oversize"))
	}
	if err := c.Policy.Apply(data); err != nil {
		return c.rejectPolicy(err)
	}
	return nil
}

func (c *Channel) rejectPolicy(cause error) error {
	// The store already audits guardrail violations, rule by rule.
	if !errors.Is(cause, domain.ErrGuardrail) {
		reason := cause.Error()
		c.audit("policy_fetch_rejected", map[string]string{"reason": reason[:min(len(reason), maxAuditReason)]})
	}
	return fmt.Errorf("%w: %w", ErrPolicyRejected, cause)
}

func (c *Channel) audit(kind string, detail map[string]string) {
	if c.Audit == nil {
		return
	}
	if _, err := c.Audit.Append(kind, detail); err != nil {
		c.report(fmt.Errorf("natsx: audit %s: %w", kind, err))
	}
}

// serverError turns a contracts.Error reply into an error. Heartbeat replies
// and policy envelopes never carry a top level "code".
func serverError(data []byte) error {
	var e contracts.Error
	if json.Unmarshal(data, &e) == nil && e.Code != "" {
		return fmt.Errorf("natsx: server replied %s: %s", e.Code, e.Message)
	}
	return nil
}
