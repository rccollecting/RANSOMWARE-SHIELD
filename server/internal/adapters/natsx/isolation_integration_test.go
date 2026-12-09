//go:build integration

package natsx_test

import (
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/testutil/natsfab"
)

func TestAgentsAreConfinedToTheirOwnSubjects(t *testing.T) {
	f := natsfab.Start(t)
	svcA, svcB := f.Service(t, f.AccA), f.Service(t, f.AccB)
	a1, err := f.Agent(t, f.AccA, "a-1", time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("a-1: %v", err)
	}
	a2, err := f.Agent(t, f.AccA, "a-2", time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("a-2: %v", err)
	}
	b1, err := f.Agent(t, f.AccB, "b-1", time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("b-1: %v", err)
	}
	subA, _ := svcA.NC.SubscribeSync("evt.>")
	subB, _ := svcB.NC.SubscribeSync("evt.>")
	for _, c := range []*natsfab.Client{svcA, svcB} {
		if err := c.NC.Flush(); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("own events reach only the own tenant", func(t *testing.T) {
		if err := a1.NC.Publish("evt.a-1.signal", []byte("one")); err != nil {
			t.Fatal(err)
		}
		if m, err := subA.NextMsg(natsfab.DeliverIn); err != nil || m.Subject != "evt.a-1.signal" {
			t.Fatalf("tenant A ingest did not get a-1's event: %v", err)
		}
		if m, err := subB.NextMsg(natsfab.Settle); err == nil {
			t.Fatalf("tenant B ingest received %q from tenant A", m.Subject)
		}
		if err := b1.NC.Publish("evt.b-1.signal", []byte("two")); err != nil {
			t.Fatal(err)
		}
		if m, err := subB.NextMsg(natsfab.DeliverIn); err != nil || m.Subject != "evt.b-1.signal" {
			t.Fatalf("tenant B ingest did not get b-1's event: %v", err)
		}
		if m, err := subA.NextMsg(natsfab.Settle); err == nil {
			t.Fatalf("tenant A ingest received %q from tenant B", m.Subject)
		}
	})

	t.Run("cannot publish as another agent or in another tenant namespace", func(t *testing.T) {
		for _, subject := range []string{"evt.a-2.signal", "evt.b-1.signal", "hb.a-2", "cmd.a-2", "ctl.broadcast", "rpc.admin"} {
			if err := a1.NC.Publish(subject, []byte("x")); err != nil {
				t.Fatal(err)
			}
			a1.WaitErr(t, `Publish to "`+subject+`"`)
		}
		if m, err := subA.NextMsg(natsfab.Settle); err == nil {
			t.Fatalf("denied publish still reached ingest: %q", m.Subject)
		}
		if m, err := subB.NextMsg(natsfab.Settle); err == nil {
			t.Fatalf("denied publish reached tenant B: %q", m.Subject)
		}
	})

	t.Run("cannot subscribe to other agents, wildcards or inboxes", func(t *testing.T) {
		for _, subject := range []string{"cmd.a-2", "cmd.b-1", "cmd.*", ">", "evt.>", "_INBOX.>", "_INBOX.a-2.>"} {
			if _, err := a1.NC.SubscribeSync(subject); err != nil {
				t.Fatal(err)
			}
			a1.WaitErr(t, `Subscription to "`+subject+`"`)
		}
	})

	t.Run("own nudge and broadcast arrive, only to the addressee", func(t *testing.T) {
		nudge, _ := a1.NC.SubscribeSync("cmd.a-1")
		bcast, _ := a1.NC.SubscribeSync("ctl.broadcast")
		otherNudge, _ := a2.NC.SubscribeSync("cmd.a-2")
		_ = a1.NC.Flush()
		_ = a2.NC.Flush()
		_ = svcA.NC.Publish("cmd.a-1", []byte("go"))
		_ = svcA.NC.Publish("ctl.broadcast", []byte("epoch"))
		if m, err := nudge.NextMsg(natsfab.DeliverIn); err != nil || string(m.Data) != "go" {
			t.Fatalf("a-1 missed its nudge: %v", err)
		}
		if m, err := bcast.NextMsg(natsfab.DeliverIn); err != nil || string(m.Data) != "epoch" {
			t.Fatalf("a-1 missed the broadcast: %v", err)
		}
		if m, err := otherNudge.NextMsg(natsfab.Settle); err == nil {
			t.Fatalf("a-2 received a-1's nudge %q", m.Data)
		}
	})

	t.Run("request reply works through the agent's own inbox only", func(t *testing.T) {
		if _, err := svcA.NC.Subscribe("hb.*", func(m *nats.Msg) { _ = m.Respond([]byte("pong")) }); err != nil {
			t.Fatal(err)
		}
		if _, err := svcA.NC.Subscribe("rpc.policy.get", func(m *nats.Msg) { _ = m.Respond([]byte("policy")) }); err != nil {
			t.Fatal(err)
		}
		_ = svcA.NC.Flush()
		if m, err := a1.NC.Request("hb.a-1", nil, natsfab.DeliverIn); err != nil || string(m.Data) != "pong" {
			t.Fatalf("heartbeat: %v", err)
		}
		if m, err := a1.NC.Request("rpc.policy.get", nil, natsfab.DeliverIn); err != nil || string(m.Data) != "policy" {
			t.Fatalf("rpc.policy.get: %v", err)
		}
		if _, err := a1.NC.Request("hb.a-2", nil, natsfab.Settle); err == nil {
			t.Fatal("a-1 got a heartbeat reply as a-2")
		}
		// An agent that ignores the inbox convention cannot receive replies.
		pub, seed := natsfab.NewUserKey(t)
		token, _ := f.AccA.IssueAgentUser("a-3", pub, time.Now(), time.Hour)
		stray, err := natsfab.Connect(t, f.URL, token, seed, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stray.NC.Request("hb.a-3", nil, natsfab.Settle); err == nil {
			t.Fatal("default _INBOX.> request worked: inbox is not confined")
		}
		stray.WaitErr(t, "Permissions Violation")
	})

	t.Run("tenant JetStream is enabled with the stream cap of the design", func(t *testing.T) {
		js, err := svcA.NC.JetStream()
		if err != nil {
			t.Fatal(err)
		}
		si, err := js.AddStream(&nats.StreamConfig{
			Name: "EVENTS", Subjects: []string{"evt.>"}, Storage: nats.FileStorage,
			MaxBytes: 1 << 30, MaxAge: 7 * 24 * time.Hour, Duplicates: 2 * time.Minute,
		})
		if err != nil {
			t.Fatalf("create EVENTS stream: %v", err)
		}
		if si.Config.MaxBytes != 1<<30 {
			t.Errorf("max bytes = %d", si.Config.MaxBytes)
		}
		// The agent cannot touch the JetStream API.
		if _, err := a1.NC.Request("$JS.API.STREAM.LIST", nil, natsfab.Settle); err == nil {
			t.Error("agent reached the JetStream API")
		}
	})
}

func TestUserJWTAuthentication(t *testing.T) {
	f := natsfab.Start(t)

	t.Run("expired JWT is refused", func(t *testing.T) {
		past := time.Now().Add(-2 * time.Hour)
		if _, err := f.Agent(t, f.AccA, "a-1", past, time.Hour); err == nil {
			t.Fatal("connected with an expired JWT")
		}
	})
	t.Run("valid JWT connects", func(t *testing.T) {
		if _, err := f.Agent(t, f.AccA, "a-1", time.Now(), time.Hour); err != nil {
			t.Fatalf("fresh JWT refused: %v", err)
		}
	})
	t.Run("JWT without the matching private key is refused (no bearer use)", func(t *testing.T) {
		pub, _ := natsfab.NewUserKey(t)
		token, err := f.AccA.IssueAgentUser("a-1", pub, time.Now(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		_, otherSeed := natsfab.NewUserKey(t)
		if _, err := natsfab.Connect(t, f.URL, token, otherSeed, "_INBOX.a-1"); err == nil {
			t.Fatal("stolen JWT worked with another key")
		}
	})
	t.Run("account not registered with the operator is refused", func(t *testing.T) {
		rogueOp, _ := natsx.NewOperator()
		rogue, _ := rogueOp.NewTenantAccount("t-rogue", time.Now())
		pub, seed := natsfab.NewUserKey(t)
		token, _ := rogue.IssueAgentUser("a-1", pub, time.Now(), time.Hour)
		if _, err := natsfab.Connect(t, f.URL, token, seed, "_INBOX.a-1"); err == nil {
			t.Fatal("account signed by another operator was accepted")
		}
	})
}
