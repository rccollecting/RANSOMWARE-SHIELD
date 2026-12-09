//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/testutil"
)

var ctlT0 = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func TestControlStoreRecordsHeartbeats(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a, b := newTenant(t, owner, "a"), newTenant(t, owner, "b")
	st := &postgres.ControlStore{DB: appdb}

	if _, err := owner.Exec(`UPDATE hosts SET contact_lost_at = $2 WHERE id = $1`, a.host, ctlT0.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordHeartbeat(ctx, a.id, a.host, contracts.Heartbeat{PolicyVersion: 10}, ctlT0); err != nil {
		t.Fatal(err)
	}
	var seen time.Time
	var applied int
	var lost *time.Time
	err := owner.QueryRow(`SELECT last_seen_at, policy_version_applied, contact_lost_at FROM hosts WHERE id = $1`, a.host).Scan(&seen, &applied, &lost)
	if err != nil || !seen.Equal(ctlT0) || applied != 10 || lost != nil {
		t.Fatalf("host after heartbeat: seen=%v applied=%d lost=%v err=%v", seen, applied, lost, err)
	}
	if err := st.RecordHeartbeat(ctx, a.id, a.host, contracts.Heartbeat{PolicyVersion: 11}, ctlT0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(`SELECT policy_version_applied FROM hosts WHERE id = $1`, a.host).Scan(&applied); err != nil || applied != 11 {
		t.Errorf("applied = %d err=%v, want 11 after the next heartbeat", applied, err)
	}

	// A host of another tenant, or one that does not exist, is not touched.
	for _, agent := range []string{b.host, "99999999-9999-4999-8999-999999999999"} {
		err := st.RecordHeartbeat(ctx, a.id, agent, contracts.Heartbeat{PolicyVersion: 99}, ctlT0)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("agent %s: err = %v, want ErrNotFound", agent, err)
		}
	}
	var bSeen *time.Time
	if err := owner.QueryRow(`SELECT last_seen_at FROM hosts WHERE id = $1`, b.host).Scan(&bSeen); err != nil || bSeen != nil {
		t.Errorf("tenant B host was touched through tenant A: %v %v", bSeen, err)
	}
}

func TestControlStoreCurrentPolicyIsPerTenantAndSignedOnly(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a, b, c := newTenant(t, owner, "a"), newTenant(t, owner, "b"), newTenant(t, owner, "c")
	for _, q := range []struct {
		tenant  string
		version int
		body    string
		sig     any
	}{
		{a.id, 1, `{}`, []byte("env-a1")},
		{a.id, 2, `{"killswitch_epoch": 7}`, []byte("env-a2")},
		{a.id, 3, `{"killswitch_epoch": 9}`, nil}, // unsigned: never served
		{b.id, 5, `{"killswitch_epoch": "junk"}`, []byte("env-b5")},
	} {
		if _, err := owner.Exec(`INSERT INTO policies (tenant_id, version, body, signature) VALUES ($1, $2, $3::jsonb, $4)`, q.tenant, q.version, q.body, q.sig); err != nil {
			t.Fatal(err)
		}
	}
	st := &postgres.ControlStore{DB: appdb}

	got, err := st.CurrentPolicy(ctx, a.id)
	if err != nil || got.Version != 2 || got.KillswitchEpoch != 7 || string(got.Envelope) != "env-a2" {
		t.Fatalf("tenant A = %+v err=%v, want v2 epoch 7 env-a2", got, err)
	}
	got, err = st.CurrentPolicy(ctx, b.id)
	if err != nil || got.Version != 5 || got.KillswitchEpoch != 0 || string(got.Envelope) != "env-b5" {
		t.Fatalf("tenant B = %+v err=%v, want v5, epoch 0 for a malformed value, env-b5", got, err)
	}
	got, err = st.CurrentPolicy(ctx, c.id)
	if err != nil || got.Version != 0 || got.Envelope != nil {
		t.Fatalf("tenant C = %+v err=%v, want no policy", got, err)
	}
}

func TestControlStoreSweepsSilentHosts(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	a, b := newTenant(t, owner, "a"), newTenant(t, owner, "b")
	st := &postgres.ControlStore{DB: appdb}
	var recent, never string
	if err := owner.QueryRow(`INSERT INTO hosts (tenant_id, hostname, last_seen_at) VALUES ($1, 'recent', $2) RETURNING id::text`, a.id, ctlT0.Add(-10*time.Second)).Scan(&recent); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(`INSERT INTO hosts (tenant_id, hostname) VALUES ($1, 'never') RETURNING id::text`, a.id).Scan(&never); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{a.host, b.host} {
		if _, err := owner.Exec(`UPDATE hosts SET last_seen_at = $2 WHERE id = $1`, h, ctlT0.Add(-5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	cutoff := ctlT0.Add(-time.Minute)

	n, err := st.SweepLostHeartbeats(ctx, a.id, cutoff, ctlT0)
	if err != nil || n != 1 {
		t.Fatalf("first sweep: n=%d err=%v, want 1 (only the silent host)", n, err)
	}
	var lostAt time.Time
	if err := owner.QueryRow(`SELECT contact_lost_at FROM hosts WHERE id = $1`, a.host).Scan(&lostAt); err != nil || !lostAt.Equal(ctlT0) {
		t.Errorf("contact_lost_at = %v err=%v, want %v", lostAt, err, ctlT0)
	}
	var kind, src string
	var signals int
	err = owner.QueryRow(`SELECT count(*), min(kind), min(body->>'source') FROM signals WHERE host_id = $1`, a.host).Scan(&signals, &kind, &src)
	if err != nil || signals != 1 || kind != "heartbeat_lost" || src != "server" {
		t.Fatalf("signals: n=%d kind=%q source=%q err=%v", signals, kind, src, err)
	}
	if n, _ := st.SweepLostHeartbeats(ctx, a.id, cutoff, ctlT0.Add(time.Second)); n != 0 {
		t.Errorf("second sweep marked %d hosts, want 0 (already marked)", n)
	}
	// Other tenant's silent host and the healthy / never-seen hosts are untouched.
	var other int
	if err := owner.QueryRow(`SELECT count(*) FROM hosts WHERE contact_lost_at IS NOT NULL AND id IN ($1, $2, $3)`, b.host, recent, never).Scan(&other); err != nil || other != 0 {
		t.Errorf("untouched hosts marked lost: %d err=%v", other, err)
	}
	// Back, then silent again: a new signal.
	if err := st.RecordHeartbeat(ctx, a.id, a.host, contracts.Heartbeat{}, ctlT0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n, err := st.SweepLostHeartbeats(ctx, a.id, ctlT0.Add(2*time.Minute), ctlT0.Add(3*time.Minute)); err != nil || n != 2 {
		t.Fatalf("sweep after silence again: n=%d err=%v, want 2 (a.host and recent)", n, err)
	}
}
