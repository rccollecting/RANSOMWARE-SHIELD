package wire_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"

	"ransomware-shield/agent/internal/domain"
	"ransomware-shield/agent/internal/ports"
)

const sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// fullPolicy fills every field of the document, including the optional ones,
// so a field that exists on one side only shows up as a key mismatch.
func fullPolicy() domain.PolicyDoc {
	d := domain.DefaultPolicyDoc()
	d.Version = 12
	d.Mode = "enforce"
	d.Response.AutoEnabled = true
	d.Allowlist = []domain.PolicyAllow{
		{SHA256: sha},
		{Signer: "Acme Backup Ltd", Path: `C:\Program Files\Acme\backup.exe`},
		{SHA256: sha, Signer: "Acme Backup Ltd", Path: `C:\Program Files\Acme\agent.exe`},
	}
	d.HostOverrides.Protected = []string{"host-1"}
	d.ServerIPs = []string{"10.0.0.5"}
	d.MgmtIPs = []string{"10.0.0.9"}
	d.KillswitchEpoch = 3
	return d
}

// keys flattens a decoded JSON value into the set of its object key paths.
// Array elements share one path, so lists of different length compare equal.
func keys(v any, prefix string, out map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			p := prefix + "." + k
			out[p] = true
			// Weights are a free-form map keyed by signal type, not a schema.
			if k == "weights" {
				continue
			}
			keys(child, p, out)
		}
	case []any:
		for _, child := range x {
			keys(child, prefix+"[]", out)
		}
	}
}

func keySet(t *testing.T, raw []byte) map[string]bool {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode: %v", err)
	}
	out := map[string]bool{}
	keys(v, "", out)
	return out
}

func strictDecode(t *testing.T, raw []byte, into any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		t.Fatalf("generated type rejects the domain JSON (field mismatch): %v\n%s", err, raw)
	}
}

func equalKeys(t *testing.T, what string, domainJSON, genJSON []byte) {
	t.Helper()
	a, b := keySet(t, domainJSON), keySet(t, genJSON)
	for k := range a {
		if !b[k] {
			t.Errorf("%s: field %s exists in the domain but not in the contract", what, k)
		}
	}
	for k := range b {
		if !a[k] {
			t.Errorf("%s: field %s exists in the contract but not in the domain", what, k)
		}
	}
}

func TestPolicyRoundTripDomainToContractAndBack(t *testing.T) {
	t.Parallel()
	want := fullPolicy()
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}

	var gen contracts.Policy
	strictDecode(t, raw, &gen)
	back, err := json.Marshal(gen)
	if err != nil {
		t.Fatal(err)
	}
	equalKeys(t, "policy", raw, back)

	var got domain.PolicyDoc
	if err := json.Unmarshal(back, &got); err != nil {
		t.Fatalf("domain rejects the contract JSON: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip changed the policy:\n got %+v\nwant %+v", got, want)
	}
}

func TestDefaultPolicyIsAValidContractPolicy(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(domain.DefaultPolicyDoc())
	if err != nil {
		t.Fatal(err)
	}
	var gen contracts.Policy
	strictDecode(t, raw, &gen)
	if gen.Thresholds.High != 70 || gen.Thresholds.Critical != 90 || gen.Mode != contracts.Mode("shadow") {
		t.Fatalf("contract decoded the defaults wrongly: %+v", gen)
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	t.Parallel()
	payload, err := json.Marshal(domain.EnvelopePayload{
		Kind: domain.KindPolicy, TenantID: "t1", Target: "*", Seq: 9,
		IssuedAt:  time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
		ExpiresAt: time.Date(2026, 12, 8, 12, 10, 0, 0, time.UTC),
		Body:      json.RawMessage(`{"version":9}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	env := domain.Envelope{
		Payload: payload,
		Sigs:    []domain.Signature{{Kid: "k1", Sig: []byte{1, 2, 3}}, {Kid: "k2", Sig: []byte{4}}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	var gen contracts.SignedEnvelope
	strictDecode(t, raw, &gen)
	if !bytes.Equal(gen.Payload, payload) || len(gen.Sigs) != 2 || gen.Sigs[1].Kid != "k2" {
		t.Fatalf("contract envelope differs: %+v", gen)
	}
	back, err := json.Marshal(gen)
	if err != nil {
		t.Fatal(err)
	}
	equalKeys(t, "envelope", raw, back)
	var got domain.Envelope
	if err := json.Unmarshal(back, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, env) {
		t.Fatalf("round trip changed the envelope:\n got %+v\nwant %+v", got, env)
	}
}

func TestEnvelopePayloadRoundTrip(t *testing.T) {
	t.Parallel()
	body, err := json.Marshal(fullPolicy())
	if err != nil {
		t.Fatal(err)
	}
	want := domain.EnvelopePayload{
		Kind: domain.KindPolicy, TenantID: "t1", Target: "agent-7", Seq: 4,
		IssuedAt:  time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
		ExpiresAt: time.Date(2026, 12, 8, 12, 10, 0, 0, time.UTC),
		Body:      body,
	}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var gen contracts.EnvelopePayload
	strictDecode(t, raw, &gen)
	if !gen.Kind.Valid() {
		t.Fatalf("kind %q is not in the contract enum", gen.Kind)
	}
	back, err := json.Marshal(gen)
	if err != nil {
		t.Fatal(err)
	}
	equalKeys(t, "payload", raw, back)
	var got domain.EnvelopePayload
	if err := json.Unmarshal(back, &got); err != nil {
		t.Fatal(err)
	}
	if got.Kind != want.Kind || got.TenantID != want.TenantID || got.Target != want.Target ||
		got.Seq != want.Seq || !got.IssuedAt.Equal(want.IssuedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatalf("payload header changed: %+v", got)
	}
	// The body must still be a policy the domain accepts, field for field.
	var doc domain.PolicyDoc
	if err := json.Unmarshal(got.Body, &doc); err != nil {
		t.Fatalf("body no longer decodes as a policy: %v", err)
	}
	if !reflect.DeepEqual(doc, fullPolicy()) {
		t.Fatalf("policy body changed through the contract:\n got %+v", doc)
	}
}

func TestAuditEntryRoundTrip(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"policy_rejected_guardrail", "policy_applied", "would_have_acted", "agent_tamper"} {
		want := ports.AuditEntry{
			Seq: 7, ID: "0b6f6d5e-1f0e-4c43-9b53-0a7c3f1d2e44",
			At:   time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
			Kind: kind, Detail: map[string]string{"rule": "thresholds", "detail": "x"},
			PrevHash: "aa", Hash: "bb",
		}
		raw, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		var gen contracts.AuditEvent
		strictDecode(t, raw, &gen)
		if !gen.Kind.Valid() {
			t.Errorf("kind %q is not in the contract enum", kind)
		}
		back, err := json.Marshal(gen)
		if err != nil {
			t.Fatal(err)
		}
		equalKeys(t, "audit "+kind, raw, back)
		var got ports.AuditEntry
		if err := json.Unmarshal(back, &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round trip changed the audit entry: got %+v want %+v", got, want)
		}
	}
}

// The enroll response carries the signed policy as the contract envelope. The
// agent re-marshals it for domain.ApplyPolicy, so the domain envelope must
// read what the contract type writes, byte for byte.
func TestEnrollResponseCarriesDomainEnvelope(t *testing.T) {
	t.Parallel()
	env := domain.Envelope{Payload: []byte(`{"kind":"policy"}`), Sigs: []domain.Signature{{Kid: "k1", Sig: []byte{9, 8}}}}
	envJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"agent_id":"a1","cert":"C","ca_chain":"CA","agents_url":"wss://x","tenant_pubkey":"AQID",` +
		`"tenant_id":"t1","tenant_kid":"k1","breakglass_secret":"BAUG","policy":` + string(envJSON) + `}`)
	var gen contracts.EnrollResponse
	strictDecode(t, raw, &gen)
	if gen.TenantId != "t1" || gen.TenantKid != "k1" || gen.CaChain != "CA" ||
		!bytes.Equal(gen.BreakglassSecret, []byte{4, 5, 6}) || !bytes.Equal(gen.TenantPubkey, []byte{1, 2, 3}) {
		t.Fatalf("enroll fields lost: %+v", gen)
	}
	back, err := json.Marshal(gen.Policy)
	if err != nil {
		t.Fatal(err)
	}
	var got domain.Envelope
	if err := json.Unmarshal(back, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, env) {
		t.Fatalf("policy envelope changed: %+v", got)
	}
}
