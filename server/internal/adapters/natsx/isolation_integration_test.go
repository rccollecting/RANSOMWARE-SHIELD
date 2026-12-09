//go:build integration

package natsx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"ransomware-shield/server/internal/testutil/natstest"
)

const (
	settle     = 600 * time.Millisecond // how long "nothing arrives" is observed
	deliverIn  = 3 * time.Second
	authFolder = "/etc/nats/auth/"
)

// fabric is a real nats-server in operator mode with the repo's nats.conf,
// two tenants (A: a-1, a-2; B: b-1) and one ingest service user per tenant.
type fabric struct {
	url        string
	opCtx      *Operator
	accA, accB *Account
}

type client struct {
	nc   *nats.Conn
	errs chan string
}

func (c *client) waitErr(t *testing.T, substr string) {
	t.Helper()
	deadline := time.After(deliverIn)
	for {
		select {
		case e := <-c.errs:
			if strings.Contains(e, substr) {
				return
			}
		case <-deadline:
			t.Fatalf("no error containing %q", substr)
		}
	}
}

func connect(t *testing.T, url, userJWT string, seed []byte, inboxPrefix string) (*client, error) {
	t.Helper()
	c := &client{errs: make(chan string, 64)}
	opts := []nats.Option{
		nats.UserJWTAndSeed(userJWT, string(seed)),
		nats.NoReconnect(),
		nats.Timeout(3 * time.Second),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { c.errs <- err.Error() }),
	}
	if inboxPrefix != "" {
		opts = append(opts, nats.CustomInboxPrefix(inboxPrefix))
	}
	nc, err := nats.Connect(url, opts...)
	if err != nil {
		return nil, err
	}
	t.Cleanup(nc.Close)
	c.nc = nc
	return c, nil
}

func newUserKey(t *testing.T) (pub string, seed []byte) {
	t.Helper()
	kp, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ = kp.PublicKey()
	seed, _ = kp.Seed()
	return pub, seed
}

func (f *fabric) agent(t *testing.T, acc *Account, agentID string, issuedAt time.Time, ttl time.Duration) (*client, error) {
	t.Helper()
	pub, seed := newUserKey(t)
	token, err := acc.IssueAgentUser(agentID, pub, issuedAt, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return connect(t, f.url, token, seed, "_INBOX."+agentID)
}

func (f *fabric) service(t *testing.T, acc *Account) *client {
	t.Helper()
	pub, seed := newUserKey(t)
	token, err := acc.IssueServiceUser(pub, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, err := connect(t, f.url, token, seed, "")
	if err != nil {
		t.Fatalf("service connect: %v", err)
	}
	return c
}

func startFabric(t *testing.T) *fabric {
	t.Helper()
	now := time.Now()
	op, err := NewOperator()
	if err != nil {
		t.Fatal(err)
	}
	sys, err := op.NewSystemAccount(now)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deploy", "nats", "nats.conf"))
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := RenderServerFiles(op, sys, now)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{natstest.NATSConfigPath: conf}
	for name, content := range rendered {
		files[authFolder+name] = content
	}
	f := &fabric{url: natstest.StartNATS(t, files), opCtx: op}

	// Register the accounts at runtime through the system account, exactly as
	// the control plane does when a tenant is created.
	sysPub, sysSeed := newUserKey(t)
	sysJWT, err := sys.IssueSystemUser(sysPub, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sysConn, err := connect(t, f.url, sysJWT, sysSeed, "")
	if err != nil {
		t.Fatalf("system user connect: %v", err)
	}
	f.accA, _ = op.NewTenantAccount("t-a", now)
	f.accB, _ = op.NewTenantAccount("t-b", now)
	for _, acc := range []*Account{f.accA, f.accB} {
		if err := PushAccount(sysConn.nc, acc.JWT); err != nil {
			t.Fatalf("push %s: %v", acc.Name, err)
		}
	}
	return f
}

func TestAgentsAreConfinedToTheirOwnSubjects(t *testing.T) {
	f := startFabric(t)
	svcA, svcB := f.service(t, f.accA), f.service(t, f.accB)
	a1, err := f.agent(t, f.accA, "a-1", time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("a-1: %v", err)
	}
	a2, err := f.agent(t, f.accA, "a-2", time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("a-2: %v", err)
	}
	b1, err := f.agent(t, f.accB, "b-1", time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("b-1: %v", err)
	}
	subA, _ := svcA.nc.SubscribeSync("evt.>")
	subB, _ := svcB.nc.SubscribeSync("evt.>")
	for _, c := range []*client{svcA, svcB} {
		if err := c.nc.Flush(); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("own events reach only the own tenant", func(t *testing.T) {
		if err := a1.nc.Publish("evt.a-1.signal", []byte("one")); err != nil {
			t.Fatal(err)
		}
		if m, err := subA.NextMsg(deliverIn); err != nil || m.Subject != "evt.a-1.signal" {
			t.Fatalf("tenant A ingest did not get a-1's event: %v", err)
		}
		if m, err := subB.NextMsg(settle); err == nil {
			t.Fatalf("tenant B ingest received %q from tenant A", m.Subject)
		}
		if err := b1.nc.Publish("evt.b-1.signal", []byte("two")); err != nil {
			t.Fatal(err)
		}
		if m, err := subB.NextMsg(deliverIn); err != nil || m.Subject != "evt.b-1.signal" {
			t.Fatalf("tenant B ingest did not get b-1's event: %v", err)
		}
		if m, err := subA.NextMsg(settle); err == nil {
			t.Fatalf("tenant A ingest received %q from tenant B", m.Subject)
		}
	})

	t.Run("cannot publish as another agent or in another tenant namespace", func(t *testing.T) {
		for _, subject := range []string{"evt.a-2.signal", "evt.b-1.signal", "hb.a-2", "cmd.a-2", "ctl.broadcast", "rpc.admin"} {
			if err := a1.nc.Publish(subject, []byte("x")); err != nil {
				t.Fatal(err)
			}
			a1.waitErr(t, `Publish to "`+subject+`"`)
		}
		if m, err := subA.NextMsg(settle); err == nil {
			t.Fatalf("denied publish still reached ingest: %q", m.Subject)
		}
		if m, err := subB.NextMsg(settle); err == nil {
			t.Fatalf("denied publish reached tenant B: %q", m.Subject)
		}
	})

	t.Run("cannot subscribe to other agents, wildcards or inboxes", func(t *testing.T) {
		for _, subject := range []string{"cmd.a-2", "cmd.b-1", "cmd.*", ">", "evt.>", "_INBOX.>", "_INBOX.a-2.>"} {
			if _, err := a1.nc.SubscribeSync(subject); err != nil {
				t.Fatal(err)
			}
			a1.waitErr(t, `Subscription to "`+subject+`"`)
		}
	})

	t.Run("own nudge and broadcast arrive, only to the addressee", func(t *testing.T) {
		nudge, _ := a1.nc.SubscribeSync("cmd.a-1")
		bcast, _ := a1.nc.SubscribeSync("ctl.broadcast")
		otherNudge, _ := a2.nc.SubscribeSync("cmd.a-2")
		_ = a1.nc.Flush()
		_ = a2.nc.Flush()
		_ = svcA.nc.Publish("cmd.a-1", []byte("go"))
		_ = svcA.nc.Publish("ctl.broadcast", []byte("epoch"))
		if m, err := nudge.NextMsg(deliverIn); err != nil || string(m.Data) != "go" {
			t.Fatalf("a-1 missed its nudge: %v", err)
		}
		if m, err := bcast.NextMsg(deliverIn); err != nil || string(m.Data) != "epoch" {
			t.Fatalf("a-1 missed the broadcast: %v", err)
		}
		if m, err := otherNudge.NextMsg(settle); err == nil {
			t.Fatalf("a-2 received a-1's nudge %q", m.Data)
		}
	})

	t.Run("request reply works through the agent's own inbox only", func(t *testing.T) {
		if _, err := svcA.nc.Subscribe("hb.*", func(m *nats.Msg) { _ = m.Respond([]byte("pong")) }); err != nil {
			t.Fatal(err)
		}
		if _, err := svcA.nc.Subscribe("rpc.policy.get", func(m *nats.Msg) { _ = m.Respond([]byte("policy")) }); err != nil {
			t.Fatal(err)
		}
		_ = svcA.nc.Flush()
		if m, err := a1.nc.Request("hb.a-1", nil, deliverIn); err != nil || string(m.Data) != "pong" {
			t.Fatalf("heartbeat: %v", err)
		}
		if m, err := a1.nc.Request("rpc.policy.get", nil, deliverIn); err != nil || string(m.Data) != "policy" {
			t.Fatalf("rpc.policy.get: %v", err)
		}
		if _, err := a1.nc.Request("hb.a-2", nil, settle); err == nil {
			t.Fatal("a-1 got a heartbeat reply as a-2")
		}
		// An agent that ignores the inbox convention cannot receive replies.
		stray := &client{errs: make(chan string, 8)}
		pub, seed := newUserKey(t)
		token, _ := f.accA.IssueAgentUser("a-3", pub, time.Now(), time.Hour)
		var err error
		stray.nc, err = nats.Connect(f.url, nats.UserJWTAndSeed(token, string(seed)), nats.NoReconnect(),
			nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { stray.errs <- err.Error() }))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stray.nc.Close)
		if _, err := stray.nc.Request("hb.a-3", nil, settle); err == nil {
			t.Fatal("default _INBOX.> request worked: inbox is not confined")
		}
		stray.waitErr(t, "Permissions Violation")
	})

	t.Run("tenant JetStream is enabled with the stream cap of the design", func(t *testing.T) {
		js, err := svcA.nc.JetStream()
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
		if _, err := a1.nc.Request("$JS.API.STREAM.LIST", nil, settle); err == nil {
			t.Error("agent reached the JetStream API")
		}
	})
}

func TestUserJWTAuthentication(t *testing.T) {
	f := startFabric(t)

	t.Run("expired JWT is refused", func(t *testing.T) {
		past := time.Now().Add(-2 * time.Hour)
		if _, err := f.agent(t, f.accA, "a-1", past, time.Hour); err == nil {
			t.Fatal("connected with an expired JWT")
		}
	})
	t.Run("valid JWT connects", func(t *testing.T) {
		if _, err := f.agent(t, f.accA, "a-1", time.Now(), time.Hour); err != nil {
			t.Fatalf("fresh JWT refused: %v", err)
		}
	})
	t.Run("JWT without the matching private key is refused (no bearer use)", func(t *testing.T) {
		pub, _ := newUserKey(t)
		token, err := f.accA.IssueAgentUser("a-1", pub, time.Now(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		_, otherSeed := newUserKey(t)
		if _, err := connect(t, f.url, token, otherSeed, "_INBOX.a-1"); err == nil {
			t.Fatal("stolen JWT worked with another key")
		}
	})
	t.Run("account not registered with the operator is refused", func(t *testing.T) {
		rogueOp, _ := NewOperator()
		rogue, _ := rogueOp.NewTenantAccount("t-rogue", time.Now())
		pub, seed := newUserKey(t)
		token, _ := rogue.IssueAgentUser("a-1", pub, time.Now(), time.Hour)
		if _, err := connect(t, f.url, token, seed, "_INBOX.a-1"); err == nil {
			t.Fatal("account signed by another operator was accepted")
		}
	})
}
