//go:build integration

package natsx_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	contracts "ransomware-shield/contracts/gen/go"

	"ransomware-shield/agent/internal/adapters/natsx"
	"ransomware-shield/agent/internal/domain"
)

// The heartbeat and policy requests go through the same wss channel, with the
// custom inbox prefix the agent JWT allows, to a responder shaped like the
// control plane (hb.* and rpc.policy.get).
func TestHeartbeatAndPolicyFetchOverTheRealChannel(t *testing.T) {
	r := startRig(t)
	a := r.newAgent(t, agentID, time.Now(), time.Hour)
	conn := r.connect(t, a, nil)
	eventually(t, "the channel to connect", conn.Connected)

	h := newHBRig(t)
	h.ch.Bus = conn
	envelope := h.envelope(t, h.priv, 3, func(d *domain.PolicyDoc) { d.Mode = "enforce" })
	svc := r.connectTCP(t, r.tenant, nil, "")
	seen := make(chan contracts.Heartbeat, 4)
	if _, err := svc.Subscribe("hb.*", func(m *nats.Msg) {
		var hb contracts.Heartbeat
		if json.Unmarshal(m.Data, &hb) == nil && m.Subject == "hb."+agentID {
			seen <- hb
		}
		reply, _ := json.Marshal(contracts.HeartbeatReply{ServerTime: time.Now(), PolicyVersion: 3,
			ServerIps: &[]string{"203.0.113.10"}})
		_ = m.Respond(reply)
	}); err != nil {
		t.Fatal(err)
	}
	policy := envelope
	if _, err := svc.Subscribe("rpc.policy.get", func(m *nats.Msg) { _ = m.Respond(policy) }); err != nil {
		t.Fatal(err)
	}
	if err := svc.Flush(); err != nil {
		t.Fatal(err)
	}

	if _, err := h.ch.Heartbeat(context.Background()); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	hb := <-seen
	if hb.AgentVersion != "1.4.2" || hb.PolicyVersion != 0 || len(hb.Sensors) != 2 {
		t.Errorf("server saw %+v", hb)
	}
	if cur := h.pol.Current(); cur.Version != 3 || cur.Mode != "enforce" {
		t.Errorf("policy after the heartbeat = %+v", cur)
	}
	if len(h.ips) != 1 || h.ips[0][0] != "203.0.113.10" {
		t.Errorf("server ips = %v", h.ips)
	}

	// A forged policy over the wire is refused and the last good one stays.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	policy = h.envelope(t, other, 4, nil)
	if err := h.ch.FetchPolicy(context.Background()); !errors.Is(err, natsx.ErrPolicyRejected) {
		t.Fatalf("forged policy: err = %v", err)
	}
	if h.pol.Current().Version != 3 {
		t.Error("last good policy lost")
	}
	if kinds := h.auditKinds(); len(kinds) != 1 || kinds[0] != "policy_fetch_rejected" {
		t.Errorf("audit = %v", kinds)
	}
}
