//go:build integration

// Package natsfab starts a real nats-server in operator mode with the repo's
// nats.conf and two tenant accounts, for integration tests. It lives apart
// from testutil and from the natsx package so tests of natsx (as natsx_test)
// can use it without an import cycle through app.
package natsfab

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/testutil/natstest"
)

// Timings of the assertions: how long "nothing arrives" is observed and how
// long a delivery may take.
const (
	Settle    = 600 * time.Millisecond
	DeliverIn = 3 * time.Second

	authFolder = "/etc/nats/auth/"
)

// Fabric is a nats-server with two tenants: A (accounts "t-a") and B ("t-b").
type Fabric struct {
	URL        string
	Op         *natsx.Operator
	AccA, AccB *natsx.Account
}

// Client is a connection that records the async errors the server sends.
type Client struct {
	NC   *nats.Conn
	errs chan string
}

// WaitErr fails the test unless an async error containing substr arrives.
func (c *Client) WaitErr(t *testing.T, substr string) {
	t.Helper()
	deadline := time.After(DeliverIn)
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

// Connect opens a user connection with the given JWT and seed.
func Connect(t *testing.T, url, userJWT string, seed []byte, inboxPrefix string) (*Client, error) {
	t.Helper()
	c := &Client{errs: make(chan string, 64)}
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
	c.NC = nc
	return c, nil
}

// NewUserKey returns a fresh user nkey.
func NewUserKey(t *testing.T) (pub string, seed []byte) {
	t.Helper()
	kp, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ = kp.PublicKey()
	seed, _ = kp.Seed()
	return pub, seed
}

// Agent connects as an agent user of acc.
func (f *Fabric) Agent(t *testing.T, acc *natsx.Account, agentID string, issuedAt time.Time, ttl time.Duration) (*Client, error) {
	t.Helper()
	pub, seed := NewUserKey(t)
	token, err := acc.IssueAgentUser(agentID, pub, issuedAt, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return Connect(t, f.URL, token, seed, "_INBOX."+agentID)
}

// Service connects as the ingest service user of acc.
func (f *Fabric) Service(t *testing.T, acc *natsx.Account) *Client {
	t.Helper()
	pub, seed := NewUserKey(t)
	token, err := acc.IssueServiceUser(pub, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Connect(t, f.URL, token, seed, "")
	if err != nil {
		t.Fatalf("service connect: %v", err)
	}
	return c
}

// Start boots the server and registers both tenant accounts through the
// system account, exactly as the control plane does when a tenant is created.
func Start(t *testing.T) *Fabric {
	t.Helper()
	now := time.Now()
	op, err := natsx.NewOperator()
	if err != nil {
		t.Fatal(err)
	}
	sys, err := op.NewSystemAccount(now)
	if err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(filepath.Join(repoRoot(), "deploy", "nats", "nats.conf"))
	if err != nil {
		t.Fatal(err)
	}
	rendered, err := natsx.RenderServerFiles(op, sys, now)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{natstest.NATSConfigPath: conf}
	for name, content := range rendered {
		files[authFolder+name] = content
	}
	f := &Fabric{URL: natstest.StartNATS(t, files), Op: op}

	sysPub, sysSeed := NewUserKey(t)
	sysJWT, err := sys.IssueSystemUser(sysPub, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sysConn, err := Connect(t, f.URL, sysJWT, sysSeed, "")
	if err != nil {
		t.Fatalf("system user connect: %v", err)
	}
	f.AccA, _ = op.NewTenantAccount("t-a", now)
	f.AccB, _ = op.NewTenantAccount("t-b", now)
	for _, acc := range []*natsx.Account{f.AccA, f.AccB} {
		if err := natsx.PushAccount(sysConn.NC, acc.JWT); err != nil {
			t.Fatalf("push %s: %v", acc.Name, err)
		}
	}
	return f
}

func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..")
}
