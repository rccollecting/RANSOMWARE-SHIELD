//go:build integration

package natsx_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"ransomware-shield/agent/internal/adapters/natsx"
	"ransomware-shield/agent/internal/adapters/store"
)

// errLog collects async errors from the connection.
type errLog struct {
	mu   sync.Mutex
	msgs []string
}

func (l *errLog) add(err error) {
	l.mu.Lock()
	l.msgs = append(l.msgs, err.Error())
	l.mu.Unlock()
}

func (l *errLog) has(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range l.msgs {
		if strings.Contains(strings.ToLower(m), strings.ToLower(substr)) {
			return true
		}
	}
	return false
}

// streamIDs returns the Nats-Msg-Id of every message in EVENTS, in stream order.
func (r *rig) streamIDs(t *testing.T) []string {
	t.Helper()
	info, err := r.js.StreamInfo("EVENTS")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for seq := info.State.FirstSeq; seq <= info.State.LastSeq && info.State.Msgs > 0; seq++ {
		m, err := r.js.GetMsg("EVENTS", seq)
		if err != nil {
			t.Fatalf("get seq %d: %v", seq, err)
		}
		ids = append(ids, m.Header.Get(nats.MsgIdHdr))
	}
	return ids
}

func TestOutboxDeliveredInOrderExactlyOnceAcrossReconnect(t *testing.T) {
	r := startRig(t)
	a := r.newAgent(t, agentID, time.Now(), time.Hour)
	conn := r.connect(t, a, nil)
	ob, _ := queue(t, 25)
	ch := newChannel(conn, ob)
	ctx := context.Background()

	eventually(t, "the channel to connect", conn.Connected)
	if n, err := ch.Drain(ctx); err != nil || n != 25 {
		t.Fatalf("first drain = %d, %v", n, err)
	}

	// The bus goes away: new events pile up in the outbox and nothing is lost.
	r.proxy.Block(true)
	r.proxy.Cut()
	eventually(t, "the disconnect", func() bool { return !conn.Connected() })
	for i := 26; i <= 50; i++ {
		ev := newSignal(uuid(i))
		if err := ob.Publish(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ch.Drain(ctx); err == nil {
		t.Fatal("Drain succeeded with the bus down")
	}
	if pending, _ := ob.Pending(100); len(pending) != 25 {
		t.Fatalf("%d entries queued while offline, want 25", len(pending))
	}

	// The bus is back: the channel reconnects on its own and the queue drains.
	r.proxy.Block(false)
	eventually(t, "the reconnect", conn.Connected)
	if n, err := ch.Drain(ctx); err != nil || n != 25 {
		t.Fatalf("drain after reconnect = %d, %v", n, err)
	}

	// A crash between PubAck and MarkSent resends: the stream drops the repeat.
	for _, id := range []string{uuid(1), uuid(25), uuid(50)} {
		subject, data, err := natsx.EncodeEntry(agentID, doc("shadow"), store.Entry{ID: id, Subject: store.SubjectEvent,
			Payload: mustJSON(t, newSignal(id))})
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.Publish(ctx, subject, id, data); err != nil {
			t.Fatalf("resend %s: %v", id, err)
		}
	}

	got := r.streamIDs(t)
	if len(got) != 50 {
		t.Fatalf("stream holds %d messages, want 50 (exactly once)", len(got))
	}
	for i, id := range got {
		if id != uuid(i+1) {
			t.Fatalf("stream[%d] = %s, want %s (order)", i, id, uuid(i+1))
		}
	}
}

func TestAnotherAgentsSubjectsAreDenied(t *testing.T) {
	r := startRig(t)
	a := r.newAgent(t, agentID, time.Now(), time.Hour)
	var errs errLog
	conn := r.connect(t, a, errs.add)
	eventually(t, "the channel to connect", conn.Connected)

	other := "9c1d6a52-3b0e-4d53-bd5a-0f8e5f3a7c11"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := conn.Publish(ctx, "evt."+other+".signal", uuid(77), []byte(`{}`)); err == nil {
		t.Fatal("publish to another agent's subject was acknowledged")
	}
	eventually(t, "the permissions violation", func() bool { return errs.has("permissions violation") })
	if ids := r.streamIDs(t); len(ids) != 0 {
		t.Errorf("stream holds %v from a denied publish", ids)
	}
	// Its own subject still works on the same connection.
	subject, data, _ := natsx.EncodeEntry(agentID, doc("shadow"), store.Entry{ID: uuid(1), Subject: store.SubjectEvent,
		Payload: mustJSON(t, newSignal(uuid(1)))})
	if err := conn.Publish(context.Background(), subject, uuid(1), data); err != nil {
		t.Errorf("own subject: %v", err)
	}
}

func TestExpiredAndRevokedCredentialsAreRejected(t *testing.T) {
	r := startRig(t)

	expired := r.newAgent(t, agentID, time.Now().Add(-2*time.Hour), time.Hour)
	var errs errLog
	c := r.connect(t, expired, errs.add)
	eventually(t, "the authorization error", func() bool { return errs.has("authorization") })
	if c.Connected() {
		t.Error("expired credentials connected")
	}

	revoked := r.newAgent(t, "7d1f9e0a-5b64-4c0a-9a4e-2a1c3b5d6e7f", time.Now().Add(-time.Minute), time.Hour)
	ok := r.connect(t, revoked, nil)
	eventually(t, "the valid credentials to connect", ok.Connected)
	r.pushAccount(t, map[string]time.Time{revoked.pub: time.Now().Add(time.Minute)})
	var errs2 errLog
	fresh := r.connect(t, revoked, errs2.add)
	eventually(t, "the revoked credentials to be refused", func() bool { return errs2.has("authorization") })
	if fresh.Connected() {
		t.Error("revoked credentials connected")
	}
}

func TestClientCertificateFromAnotherCAIsRefused(t *testing.T) {
	r := startRig(t)
	a := r.newAgent(t, agentID, time.Now(), time.Hour)
	rogue := newCA(t, "rogue-ca").issue(t, "agent", x509.ExtKeyUsageClientAuth, nil)
	a.creds.CertPEM = string(rogue.certPEM)
	kder, _ := x509.MarshalECPrivateKey(rogue.key)
	a.creds.SealedTLSKey, _ = a.creds.Sealer.Seal(kder, installID)

	conn := r.connect(t, a, nil)
	time.Sleep(2 * time.Second)
	if conn.Connected() {
		t.Fatal("connected with a certificate from another CA")
	}
}

func TestChannelNeverLogsSecrets(t *testing.T) {
	r := startRig(t)
	a := r.newAgent(t, agentID, time.Now(), time.Hour)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var errs errLog
	conn := r.connect(t, a, func(err error) { errs.add(err); log.Error("channel", "err", err) })
	eventually(t, "the channel to connect", conn.Connected)
	_ = conn.Publish(context.Background(), "evt.other.signal", uuid(1), []byte(`{}`)) // provoke an error
	time.Sleep(time.Second)

	seed, _ := a.creds.Sealer.Open(a.creds.SealedNKeySeed, installID)
	for _, secret := range []string{a.creds.JWT, string(seed), string(a.creds.SealedTLSKey)} {
		if secret != "" && (strings.Contains(logs.String(), secret) || strings.Contains(strings.Join(errs.msgs, "\n"), secret)) {
			t.Fatal("a credential reached the logs")
		}
	}
}
