package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/domain"
)

type fakeControl struct {
	hbTenant, hbAgent string
	hbVersion         int64
	hbAt              time.Time
	hbErr             error
	policy            PolicyState
	policyErr         error
}

func (f *fakeControl) RecordHeartbeat(_ context.Context, tenant, agent string, hb contracts.Heartbeat, at time.Time) error {
	f.hbTenant, f.hbAgent, f.hbVersion, f.hbAt = tenant, agent, hb.PolicyVersion, at
	return f.hbErr
}

func (f *fakeControl) CurrentPolicy(context.Context, string) (PolicyState, error) {
	return f.policy, f.policyErr
}

func envelopeFor(tenant, kind string) []byte {
	payload, _ := json.Marshal(map[string]any{"kind": kind, "tenant_id": tenant, "target": "*", "seq": 3})
	env, _ := json.Marshal(map[string]any{"payload": base64.StdEncoding.EncodeToString(payload), "sigs": []any{}})
	return env
}

var ctlNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func newHeartbeats(st *fakeControl) *Heartbeats {
	return &Heartbeats{Store: st, Now: func() time.Time { return ctlNow }, ServerIPs: []string{"203.0.113.10"}}
}

func hbBody(mut func(m map[string]any)) []byte {
	m := map[string]any{
		"agent_version": "1.0.0", "policy_version": 10, "killswitch_epoch": 1,
		"sensors": []any{map[string]any{"name": "fs", "ok": true}},
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func TestHeartbeatRepliesWithServerState(t *testing.T) {
	st := &fakeControl{policy: PolicyState{Version: 11, KillswitchEpoch: 4, Envelope: envelopeFor(ingTenantA, "policy")}}
	reply := newHeartbeats(st).Handle(context.Background(), ingTenantA, "hb."+ingAgent1, hbBody(nil))

	var got contracts.HeartbeatReply
	if err := json.Unmarshal(reply, &got); err != nil {
		t.Fatalf("reply %q: %v", reply, err)
	}
	if got.PolicyVersion != 11 || got.KillswitchEpoch != 4 || !got.ServerTime.Equal(ctlNow) {
		t.Errorf("reply = %+v", got)
	}
	if got.PendingCmds == nil || *got.PendingCmds != 0 || got.ServerIps == nil || (*got.ServerIps)[0] != "203.0.113.10" {
		t.Errorf("pending/server_ips = %+v", got)
	}
	// The agent is the subject token, the tenant the credential; the reported
	// applied version and the injected clock reach the store.
	if st.hbTenant != ingTenantA || st.hbAgent != ingAgent1 || st.hbVersion != 10 || !st.hbAt.Equal(ctlNow) {
		t.Errorf("recorded %+v", st)
	}
}

func TestHeartbeatErrorReplies(t *testing.T) {
	cases := []struct {
		name    string
		subject string
		body    []byte
		st      *fakeControl
		code    string
	}{
		{"unknown agent", "hb." + ingAgent1, hbBody(nil), &fakeControl{hbErr: domain.ErrNotFound}, "unknown_agent"},
		{"database down", "hb." + ingAgent1, hbBody(nil), &fakeControl{hbErr: errors.New("conn refused")}, "unavailable"},
		{"policy lookup down", "hb." + ingAgent1, hbBody(nil), &fakeControl{policyErr: errors.New("conn refused")}, "unavailable"},
		{"bad subject", "hb.nope", hbBody(nil), &fakeControl{}, "invalid"},
		{"unknown field", "hb." + ingAgent1, hbBody(func(m map[string]any) { m["tenant_id"] = ingTenantB }), &fakeControl{}, "invalid"},
		{"oversize", "hb." + ingAgent1, hbBody(func(m map[string]any) { m["agent_version"] = strings.Repeat("a", maxHeartbeatBytes) }), &fakeControl{}, "invalid"},
		{"not json", "hb." + ingAgent1, []byte("{"), &fakeControl{}, "invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reply := newHeartbeats(c.st).Handle(context.Background(), ingTenantA, c.subject, c.body)
			var e contracts.Error
			if err := json.Unmarshal(reply, &e); err != nil || e.Code != c.code {
				t.Fatalf("reply %q: code %q err %v, want %q", reply, e.Code, err, c.code)
			}
		})
	}
}

func TestPolicyServerServesOnlyTheTenantsOwnEnvelope(t *testing.T) {
	env := envelopeFor(ingTenantA, "policy")
	ok := &PolicyServer{Store: &fakeControl{policy: PolicyState{Version: 3, Envelope: env}}}
	if got := ok.Handle(context.Background(), ingTenantA); string(got) != string(env) {
		t.Fatalf("reply = %q, want the stored envelope verbatim", got)
	}

	cases := []struct {
		name string
		st   *fakeControl
		code string
	}{
		{"envelope of another tenant", &fakeControl{policy: PolicyState{Version: 3, Envelope: envelopeFor(ingTenantB, "policy")}}, "policy_unavailable"},
		{"envelope of another kind", &fakeControl{policy: PolicyState{Version: 3, Envelope: envelopeFor(ingTenantA, "command")}}, "policy_unavailable"},
		{"garbage envelope", &fakeControl{policy: PolicyState{Version: 3, Envelope: []byte("{")}}, "policy_unavailable"},
		{"no policy yet", &fakeControl{}, "no_policy"},
		{"database down", &fakeControl{policyErr: errors.New("conn refused")}, "unavailable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var e contracts.Error
			reply := (&PolicyServer{Store: c.st}).Handle(context.Background(), ingTenantA)
			if err := json.Unmarshal(reply, &e); err != nil || e.Code != c.code {
				t.Fatalf("reply %q: code %q err %v, want %q", reply, e.Code, err, c.code)
			}
		})
	}
}

func TestParseIPList(t *testing.T) {
	got, err := ParseIPList(" 203.0.113.10, 2001:db8::1 ,")
	if err != nil || len(got) != 2 || got[0] != "203.0.113.10" || got[1] != "2001:db8::1" {
		t.Fatalf("ParseIPList = %v, %v", got, err)
	}
	if _, err := ParseIPList("203.0.113.10,not-an-ip"); err == nil {
		t.Error("an invalid entry must be an error")
	}
	if got, err := ParseIPList(""); err != nil || len(got) != 0 {
		t.Errorf("empty list = %v, %v", got, err)
	}
}
