package natsx_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"

	"ransomware-shield/agent/internal/adapters/fake"
	"ransomware-shield/agent/internal/adapters/natsx"
	"ransomware-shield/agent/internal/domain"
)

var policyNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// hbRig wires a Channel to a fake bus and a real policy store with a pinned
// tenant key.
type hbRig struct {
	ch    *natsx.Channel
	bus   *fakeBus
	pol   *fake.PolicyStore
	audit *fake.Audit
	priv  ed25519.PrivateKey
	ips   [][]string
	mu    sync.Mutex
	errs  []error
}

func newHBRig(t *testing.T) *hbRig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	trust := domain.Trust{TenantID: "t1", AgentID: agentID, Keys: map[string]ed25519.PublicKey{"k1": pub}}
	r := &hbRig{bus: &fakeBus{}, audit: &fake.Audit{}, priv: priv}
	r.pol = fake.NewPolicyStore(trust, domain.DefaultPolicyDoc())
	r.pol.SetNow(policyNow)
	ob, _ := queue(t, 0)
	r.ch = &natsx.Channel{
		AgentID: agentID, Bus: r.bus, Outbox: ob, Policy: r.pol, Audit: r.audit, Version: "1.4.2",
		State: func() natsx.HeartbeatState {
			return natsx.HeartbeatState{
				Sensors: []natsx.SensorState{
					{Name: "etw", OK: true},
					{Name: "fileactivity", OK: false, Degraded: 3},
				},
				SkippedCanary: []string{`D:\Share`},
				Isolation:     domain.IsolationSMBCut,
			}
		},
		OnServerIPs: func(ips []string) { r.ips = append(r.ips, ips) },
		OnError: func(err error) {
			r.mu.Lock()
			r.errs = append(r.errs, err)
			r.mu.Unlock()
		},
	}
	return r
}

func (r *hbRig) envelope(t *testing.T, key ed25519.PrivateKey, seq int64, mutate func(*domain.PolicyDoc)) []byte {
	t.Helper()
	d := domain.DefaultPolicyDoc()
	d.Version = seq
	if mutate != nil {
		mutate(&d)
	}
	body, _ := json.Marshal(d)
	payload, _ := json.Marshal(domain.EnvelopePayload{Kind: domain.KindPolicy, TenantID: "t1", Target: "*", Seq: seq,
		IssuedAt: policyNow, ExpiresAt: policyNow.Add(10 * time.Minute), Body: body})
	raw, _ := json.Marshal(domain.Envelope{Payload: payload,
		Sigs: []domain.Signature{{Kid: "k1", Sig: ed25519.Sign(key, payload)}}})
	return raw
}

// serve answers hb with reply and rpc.policy.get with policy.
func (r *hbRig) serve(reply contracts.HeartbeatReply, policy []byte) {
	r.bus.reply = func(subject string, _ []byte) ([]byte, error) {
		if subject == "rpc.policy.get" {
			return policy, nil
		}
		return json.Marshal(reply)
	}
}

func (r *hbRig) auditKinds() []string {
	var kinds []string
	for _, e := range r.audit.Entries() {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func ptr[T any](v T) *T { return &v }

func TestHeartbeatCarriesVersionsAndSensorStates(t *testing.T) {
	r := newHBRig(t)
	r.serve(contracts.HeartbeatReply{ServerTime: policyNow}, nil)
	if _, err := r.ch.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.bus.reqs) != 1 || r.bus.reqs[0].subject != "hb."+agentID {
		t.Fatalf("requests = %+v", r.bus.reqs)
	}
	// The server decodes strictly: an unknown field would be rejected.
	var hb contracts.Heartbeat
	dec := json.NewDecoder(bytes.NewReader(r.bus.reqs[0].data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hb); err != nil {
		t.Fatalf("server would reject the heartbeat: %v", err)
	}
	if hb.AgentVersion != "1.4.2" || hb.PolicyVersion != 0 || len(hb.Sensors) != 2 ||
		!hb.Sensors[0].Ok || hb.Sensors[0].Detail != nil ||
		hb.Sensors[1].Ok || *hb.Sensors[1].Detail != "sensor_degraded=3" ||
		hb.SkippedCanaryLocations == nil || (*hb.SkippedCanaryLocations)[0] != `D:\Share` ||
		hb.IsolationState == nil || *hb.IsolationState != contracts.HeartbeatIsolationStateSmbCut {
		t.Errorf("heartbeat = %+v", hb)
	}
}

func TestHeartbeatWithoutStateStillHasASensorList(t *testing.T) {
	r := newHBRig(t)
	r.ch.State = nil
	r.serve(contracts.HeartbeatReply{ServerTime: policyNow}, nil)
	if _, err := r.ch.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(r.bus.reqs[0].data), `"sensors":[]`) {
		t.Errorf("sensors must be an empty list, got %s", r.bus.reqs[0].data)
	}
}

func TestHeartbeatErrorReplyIsAnError(t *testing.T) {
	r := newHBRig(t)
	r.bus.reply = func(string, []byte) ([]byte, error) {
		return json.Marshal(contracts.Error{Code: "unknown_agent", Message: "agent is not enrolled"})
	}
	_, err := r.ch.Heartbeat(context.Background())
	if err == nil || !strings.Contains(err.Error(), "unknown_agent") {
		t.Errorf("err = %v", err)
	}
	if _, err := newHBRig(t).ch.Heartbeat(context.Background()); err == nil {
		t.Error("a bus without a reply must fail the heartbeat")
	}
}

func TestHeartbeatAppliesOnlyValidatedServerIPs(t *testing.T) {
	r := newHBRig(t)
	r.serve(contracts.HeartbeatReply{ServerTime: policyNow, ServerIps: &[]string{"203.0.113.10", "2001:db8::5"}}, nil)
	if _, err := r.ch.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.ips) != 1 || strings.Join(r.ips[0], ",") != "203.0.113.10,2001:db8::5" {
		t.Fatalf("server ips = %v", r.ips)
	}

	// One bad entry rejects the whole list: a partial list could cut the
	// agent off from its own server during isolation.
	bad := map[string][]string{
		"loopback":    {"203.0.113.10", "127.0.0.1"},
		"unspecified": {"0.0.0.0"},
		"multicast":   {"224.0.0.1"},
		"garbage":     {"not-an-ip"},
		"too many":    make([]string, 17),
	}
	for i := range bad["too many"] {
		bad["too many"][i] = "198.51.100.1"
	}
	for name, list := range bad {
		r := newHBRig(t)
		r.serve(contracts.HeartbeatReply{ServerTime: policyNow, ServerIps: &list}, nil)
		if _, err := r.ch.Heartbeat(context.Background()); err != nil {
			t.Fatalf("%s: a bad ip list must not fail the heartbeat: %v", name, err)
		}
		if len(r.ips) != 0 {
			t.Errorf("%s: applied %v", name, r.ips)
		}
		if k := r.auditKinds(); len(k) != 1 || k[0] != "server_ips_rejected" {
			t.Errorf("%s: audit = %v", name, k)
		}
	}
}

func TestHeartbeatFetchesTheNewerPolicyAndReportsItNext(t *testing.T) {
	r := newHBRig(t)
	r.serve(contracts.HeartbeatReply{ServerTime: policyNow, PolicyVersion: 4}, r.envelope(t, r.priv, 4, func(d *domain.PolicyDoc) { d.Mode = "enforce" }))
	if _, err := r.ch.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cur := r.pol.Current(); cur.Version != 4 || cur.Mode != "enforce" {
		t.Fatalf("policy not applied: %+v", cur)
	}
	if got := len(r.bus.reqs); got != 2 || r.bus.reqs[1].subject != "rpc.policy.get" {
		t.Fatalf("requests = %+v", r.bus.reqs)
	}
	// Same version on the server: nothing to fetch, and the applied version is reported.
	r.serve(contracts.HeartbeatReply{ServerTime: policyNow, PolicyVersion: 4}, nil)
	if _, err := r.ch.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.bus.reqs) != 3 {
		t.Errorf("fetched again for the same version: %d requests", len(r.bus.reqs))
	}
	var hb contracts.Heartbeat
	_ = json.Unmarshal(r.bus.reqs[2].data, &hb)
	if hb.PolicyVersion != 4 {
		t.Errorf("reported policy version %d, want 4", hb.PolicyVersion)
	}
}

func TestFetchPolicyRejectionsKeepLastGoodAndAudit(t *testing.T) {
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	r := newHBRig(t)
	good := r.envelope(t, r.priv, 5, nil)
	cases := map[string]struct {
		reply []byte
		want  string
	}{
		"forged signature": {r.envelope(t, otherKey, 6, nil), "no valid signature"},
		"replay":           {r.envelope(t, r.priv, 5, nil), "seq not greater"},
		"garbage":          {[]byte(`<html>`), "malformed"},
		"not a policy":     {[]byte(`{"payload":"e30=","sigs":[]}`), ""},
	}
	r.bus.reply = func(string, []byte) ([]byte, error) { return good, nil }
	if err := r.ch.FetchPolicy(context.Background()); err != nil {
		t.Fatal(err)
	}
	for name, c := range cases {
		before := len(r.audit.Entries())
		r.bus.reply = func(string, []byte) ([]byte, error) { return c.reply, nil }
		err := r.ch.FetchPolicy(context.Background())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, c.want)
		}
		if cur := r.pol.Current(); cur.Version != 5 {
			t.Errorf("%s: last good lost, version = %d", name, cur.Version)
		}
		entries := r.audit.Entries()
		if len(entries) != before+1 || entries[before].Kind != "policy_fetch_rejected" {
			t.Errorf("%s: audit = %v", name, r.auditKinds())
		}
	}
}

func TestFetchPolicyServerErrorsAreNotRejections(t *testing.T) {
	r := newHBRig(t)
	r.bus.reply = func(string, []byte) ([]byte, error) {
		return json.Marshal(contracts.Error{Code: "no_policy", Message: "no signed policy yet"})
	}
	err := r.ch.FetchPolicy(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no_policy") {
		t.Errorf("err = %v", err)
	}
	if len(r.audit.Entries()) != 0 {
		t.Errorf("a server-side error was audited as a rejection: %v", r.auditKinds())
	}
	r.bus.reply = func(string, []byte) ([]byte, error) { return nil, errors.New("timeout") }
	if err := r.ch.FetchPolicy(context.Background()); err == nil {
		t.Error("a missing reply must be an error")
	}
}
