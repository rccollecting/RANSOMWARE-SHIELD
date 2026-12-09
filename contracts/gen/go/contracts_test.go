package contracts

import (
	"encoding/json"
	"testing"
)

// TestSignedEnvelopeShape pins the wire shape the agent and server rely on.
func TestSignedEnvelopeShape(t *testing.T) {
	t.Parallel()
	raw := `{"payload":"e30=","sigs":[{"kid":"tenant-1-2026-12","sig":"AAEC"}]}`
	var env SignedEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if string(env.Payload) != "{}" {
		t.Fatalf("payload bytes = %q", env.Payload)
	}
	if len(env.Sigs) != 1 || env.Sigs[0].Kid != "tenant-1-2026-12" || len(env.Sigs[0].Sig) != 3 {
		t.Fatalf("sigs = %+v", env.Sigs)
	}
}

func TestSignalAndHeartbeatTypes(t *testing.T) {
	t.Parallel()
	var s Signal
	raw := `{"id":"6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d","ts":"2026-12-08T10:00:00Z","kind":"canary_touch","weight":40}`
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		t.Fatalf("signal: %v", err)
	}
	if s.Kind != "canary_touch" || s.Weight != 40 {
		t.Fatalf("signal = %+v", s)
	}
	hb := Heartbeat{AgentVersion: "1.0.0", PolicyVersion: 3, KillswitchEpoch: 1, Sensors: []SensorStatus{{Name: "fs", Ok: true}}}
	if _, err := json.Marshal(hb); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	_ = Policy{}
	_ = Decision{}
	_ = AgentEvent{}
}
