//go:build integration

package natsx_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	contracts "ransomware-shield/contracts/gen/go"
	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/testutil"
	"ransomware-shield/server/internal/testutil/natsfab"
)

// flakyStore fails the first N SaveEvent calls like a database that is down,
// or all of them when failAll is set.
type flakyStore struct {
	app.IngestStore
	fails   atomic.Int64
	failAll bool
	calls   atomic.Int64
}

func (f *flakyStore) SaveEvent(ctx context.Context, tenant, agent string, ev contracts.AgentEvent) (int, error) {
	f.calls.Add(1)
	if f.failAll || f.fails.Add(-1) >= 0 {
		return 0, errors.New("postgres unavailable")
	}
	return f.IngestStore.SaveEvent(ctx, tenant, agent, ev)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func scalar(t *testing.T, db *sql.DB, tenant, q string) int {
	t.Helper()
	var n int
	err := postgres.WithTenantTx(context.Background(), db, tenant, func(tx *postgres.Tx) error {
		return tx.QueryRowContext(context.Background(), q).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

type ingestRig struct {
	f      *natsfab.Fabric
	tenant string
	host   string
	db     *sql.DB
	agent  *natsfab.Client
	in     *app.Ingest
}

// startIngest wires a real nats-server, a real Postgres and the ingest runner
// of tenant A. store wraps the Postgres store (nil = use it as is).
func startIngest(t *testing.T, maxDeliver int, wrap func(app.IngestStore) app.IngestStore) *ingestRig {
	t.Helper()
	owner, appdb := testutil.MigratedDB(t)
	r := &ingestRig{f: natsfab.Start(t), db: appdb}
	if err := owner.QueryRow(`INSERT INTO tenants (name) VALUES ('a') RETURNING id::text`).Scan(&r.tenant); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(`INSERT INTO hosts (tenant_id, hostname) VALUES ($1, 'h') RETURNING id::text`, r.tenant).Scan(&r.host); err != nil {
		t.Fatal(err)
	}
	var store app.IngestStore = &postgres.EventStore{DB: appdb}
	if wrap != nil {
		store = wrap(store)
	}
	r.in = &app.Ingest{Store: store}

	svc := r.f.Service(t, r.f.AccA)
	js, err := svc.NC.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := natsx.EnsureEventsStream(js); err != nil {
		t.Fatalf("ensure stream: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	runner := &natsx.IngestRunner{
		Conn: svc.NC, Tenant: r.tenant, Handler: r.in, MaxDeliver: maxDeliver,
		Delay: func(int) time.Duration { return 100 * time.Millisecond },
	}
	go func() { _ = runner.Run(ctx) }()

	r.agent, err = r.f.Agent(t, r.f.AccA, r.host, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *ingestRig) publish(t *testing.T, msgID string, ev map[string]any) {
	t.Helper()
	data, _ := json.Marshal(ev)
	m := nats.NewMsg("evt." + r.host + ".signal")
	m.Data = data
	m.Header.Set(nats.MsgIdHdr, msgID)
	if err := r.agent.NC.PublishMsg(m); err != nil {
		t.Fatal(err)
	}
	if err := r.agent.NC.Flush(); err != nil {
		t.Fatal(err)
	}
}

func (r *ingestRig) signal(id string, mut func(map[string]any)) map[string]any {
	ev := map[string]any{
		"id": id, "type": "signal", "ts": "2026-12-08T10:00:00Z", "agent_id": r.host,
		"signals": []any{map[string]any{"id": id, "ts": "2026-12-08T10:00:00Z", "kind": "canary_touch", "weight": 40}},
	}
	if mut != nil {
		mut(ev)
	}
	return ev
}

const evA, evB = "6f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d", "7f1c2a9e-0c7e-4f43-9c1e-1f2f3a4b5c6d"

func TestIngestEndToEndDedupe(t *testing.T) {
	r := startIngest(t, 0, nil)
	r.publish(t, evA, r.signal(evA, nil))
	r.publish(t, evA, r.signal(evA, nil))              // same Nats-Msg-Id: the stream drops it
	r.publish(t, "another-msg-id", r.signal(evA, nil)) // new transport id, same event: idempotent insert
	r.publish(t, evB, r.signal(evB, nil))
	eventually(t, "both events stored", func() bool { return scalar(t, r.db, r.tenant, `SELECT count(*) FROM signals`) == 2 })
	eventually(t, "redelivery counted", func() bool { return r.in.Stats().Duplicates == 1 })
	time.Sleep(natsfab.Settle)
	if got := scalar(t, r.db, r.tenant, `SELECT count(*) FROM signals`); got != 2 {
		t.Errorf("signals = %d, want 2 (one per event)", got)
	}
	if got := r.in.Stats().Stored; got != 2 {
		t.Errorf("stored counter = %d, want 2", got)
	}
}

func TestIngestEndToEndAttributionMismatch(t *testing.T) {
	r := startIngest(t, 0, nil)
	r.publish(t, evA, r.signal(evA, func(m map[string]any) { m["tenant_id"] = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" }))
	r.publish(t, evB, r.signal(evB, nil)) // a good one after it proves the poison did not block the consumer
	eventually(t, "mismatch audited", func() bool {
		return scalar(t, r.db, r.tenant, `SELECT count(*) FROM audit_log WHERE action = 'ingest_attribution_mismatch'`) == 1
	})
	eventually(t, "good event stored", func() bool { return scalar(t, r.db, r.tenant, `SELECT count(*) FROM signals`) == 1 })
	if got := r.in.Stats().Mismatches; got != 1 {
		t.Errorf("mismatch counter = %d, want 1", got)
	}
	var kindID string
	err := postgres.WithTenantTx(context.Background(), r.db, r.tenant, func(tx *postgres.Tx) error {
		return tx.QueryRow(`SELECT id::text FROM signals`).Scan(&kindID)
	})
	if err != nil || kindID != domain.EventRowID(r.tenant, r.host, evB) {
		t.Errorf("stored signal id = %q err=%v, want the one of the good event", kindID, err)
	}
}

func TestIngestEndToEndTransientFailureIsRedelivered(t *testing.T) {
	var flaky *flakyStore
	r := startIngest(t, 0, func(s app.IngestStore) app.IngestStore {
		flaky = &flakyStore{IngestStore: s}
		flaky.fails.Store(2)
		return flaky
	})
	r.publish(t, evA, r.signal(evA, nil))
	eventually(t, "event stored after the outage", func() bool { return scalar(t, r.db, r.tenant, `SELECT count(*) FROM signals`) == 1 })
	if got := flaky.calls.Load(); got != 3 {
		t.Errorf("store calls = %d, want 3 (two failures then success)", got)
	}
	if got := scalar(t, r.db, r.tenant, `SELECT count(*) FROM ingest_dead_letters`); got != 0 {
		t.Errorf("dead letters = %d, want 0: the message recovered", got)
	}
}

func TestIngestEndToEndPoisonGoesToAuditedDeadLetter(t *testing.T) {
	r := startIngest(t, 3, func(s app.IngestStore) app.IngestStore {
		return &flakyStore{IngestStore: s, failAll: true}
	})
	r.publish(t, evA, r.signal(evA, nil))
	eventually(t, "dead letter after max_deliver", func() bool {
		return scalar(t, r.db, r.tenant, `SELECT count(*) FROM ingest_dead_letters WHERE deliveries = 3`) == 1
	})
	if got := scalar(t, r.db, r.tenant, `SELECT count(*) FROM audit_log WHERE action = 'ingest_dead_letter'`); got != 1 {
		t.Errorf("dead letter audit entries = %d, want 1", got)
	}
	if got := scalar(t, r.db, r.tenant, `SELECT count(*) FROM signals`); got != 0 {
		t.Errorf("signals = %d, want 0", got)
	}
}

func TestIngestStreamKeepsEventsWhileTheConsumerIsDown(t *testing.T) {
	f := natsfab.Start(t)
	svc := f.Service(t, f.AccA)
	js, _ := svc.NC.JetStream()
	if err := natsx.EnsureEventsStream(js); err != nil {
		t.Fatalf("ensure stream: %v", err)
	}
	si, err := js.StreamInfo(natsx.EventsStream)
	if err != nil {
		t.Fatal(err)
	}
	c := si.Config
	if c.Storage != nats.FileStorage || c.MaxAge != 7*24*time.Hour || c.MaxBytes != 1<<30 || c.Duplicates != 2*time.Minute {
		t.Errorf("stream config = storage %v max_age %v max_bytes %d dup %v", c.Storage, c.MaxAge, c.MaxBytes, c.Duplicates)
	}
	if err := natsx.EnsureEventsStream(js); err != nil {
		t.Errorf("ensure must be idempotent: %v", err)
	}
	a1, err := f.Agent(t, f.AccA, "a-1", time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := a1.NC.Publish("evt.a-1.signal", []byte("queued while ingest is down")); err != nil {
		t.Fatal(err)
	}
	_ = a1.NC.Flush()
	eventually(t, "message retained by the stream", func() bool {
		si, err := js.StreamInfo(natsx.EventsStream)
		return err == nil && si.State.Msgs == 1
	})
}
