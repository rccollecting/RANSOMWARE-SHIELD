//go:build integration

package natsx_test

import (
	"encoding/json"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/testutil"
	"ransomware-shield/server/internal/testutil/natsfab"
)

func signedPolicy(t *testing.T, tenant string, seq int64) []byte {
	t.Helper()
	key, err := pki.GenerateTenantKey()
	if err != nil {
		t.Fatal(err)
	}
	env, err := key.Sign(pki.SignedPayload{
		Kind: "policy", TenantID: tenant, Target: "*", Seq: seq,
		IssuedAt: time.Now(), ExpiresAt: time.Now().Add(24 * time.Hour), Body: json.RawMessage(`{"version":2}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func payloadTenant(t *testing.T, envelope []byte) string {
	t.Helper()
	var env struct {
		Payload []byte `json:"payload"`
	}
	var p struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil || json.Unmarshal(env.Payload, &p) != nil {
		t.Fatalf("reply is not an envelope: %q", envelope)
	}
	return p.TenantID
}

func TestRespondersAnswerHeartbeatAndPolicyPerTenant(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	f := natsfab.Start(t)
	type tenantRig struct {
		id, host string
		agent    *natsfab.Client
	}
	mk := func(name string, acc *natsx.Account) *tenantRig {
		r := &tenantRig{}
		if err := owner.QueryRow(`INSERT INTO tenants (name) VALUES ($1) RETURNING id::text`, name).Scan(&r.id); err != nil {
			t.Fatal(err)
		}
		if err := owner.QueryRow(`INSERT INTO hosts (tenant_id, hostname) VALUES ($1, 'h') RETURNING id::text`, r.id).Scan(&r.host); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(`INSERT INTO policies (tenant_id, version, body, signature) VALUES ($1, 2, '{"killswitch_epoch": 3}', $2)`, r.id, signedPolicy(t, r.id, 2)); err != nil {
			t.Fatal(err)
		}
		svc := f.Service(t, acc)
		resp := &natsx.Responder{
			Conn: svc.NC, Tenant: r.id,
			Heartbeats: &app.Heartbeats{Store: &postgres.ControlStore{DB: appdb}, Now: time.Now, ServerIPs: []string{"203.0.113.10"}},
			Policy:     &app.PolicyServer{Store: &postgres.ControlStore{DB: appdb}},
		}
		if err := resp.Start(); err != nil {
			t.Fatalf("start responder: %v", err)
		}
		t.Cleanup(resp.Close)
		var err error
		if r.agent, err = f.Agent(t, acc, r.host, time.Now(), time.Hour); err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, b := mk("a", f.AccA), mk("b", f.AccB)

	t.Run("policy get returns the signed envelope of the agent's own tenant", func(t *testing.T) {
		for _, r := range []*tenantRig{a, b} {
			m, err := r.agent.NC.Request("rpc.policy.get", nil, natsfab.DeliverIn)
			if err != nil {
				t.Fatalf("rpc.policy.get: %v", err)
			}
			if got := payloadTenant(t, m.Data); got != r.id {
				t.Errorf("agent of tenant %s got the envelope of tenant %q", r.id, got)
			}
		}
	})

	t.Run("heartbeat replies with server state and records the applied version", func(t *testing.T) {
		body, _ := json.Marshal(contracts.Heartbeat{AgentVersion: "1.0.0", PolicyVersion: 2, Sensors: []contracts.SensorStatus{{Name: "fs", Ok: true}}})
		m, err := a.agent.NC.Request("hb."+a.host, body, natsfab.DeliverIn)
		if err != nil {
			t.Fatalf("heartbeat: %v", err)
		}
		var reply contracts.HeartbeatReply
		if err := json.Unmarshal(m.Data, &reply); err != nil || reply.PolicyVersion != 2 || reply.KillswitchEpoch != 3 ||
			reply.ServerIps == nil || (*reply.ServerIps)[0] != "203.0.113.10" || reply.ServerTime.IsZero() {
			t.Fatalf("reply = %s err=%v", m.Data, err)
		}
		var applied int
		var seen *time.Time
		if err := owner.QueryRow(`SELECT policy_version_applied, last_seen_at FROM hosts WHERE id = $1`, a.host).Scan(&applied, &seen); err != nil || applied != 2 || seen == nil {
			t.Errorf("host a: applied=%d seen=%v err=%v", applied, seen, err)
		}
		var bSeen *time.Time
		if err := owner.QueryRow(`SELECT last_seen_at FROM hosts WHERE id = $1`, b.host).Scan(&bSeen); err != nil || bSeen != nil {
			t.Errorf("tenant B host touched by A's heartbeat: %v %v", bSeen, err)
		}
	})

	t.Run("heartbeat of an agent that is not a host is refused", func(t *testing.T) {
		stranger, err := f.Agent(t, f.AccA, "99999999-9999-4999-8999-999999999999", time.Now(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		m, err := stranger.NC.Request("hb.99999999-9999-4999-8999-999999999999", []byte(`{"agent_version":"1","policy_version":1,"killswitch_epoch":0,"sensors":[]}`), natsfab.DeliverIn)
		var e contracts.Error
		if err != nil || json.Unmarshal(m.Data, &e) != nil || e.Code != "unknown_agent" {
			t.Fatalf("reply = %v err=%v, want unknown_agent", m, err)
		}
	})
}
