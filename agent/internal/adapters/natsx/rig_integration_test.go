//go:build integration

package natsx_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"

	"ransomware-shield/agent/internal/adapters/fake"
	"ransomware-shield/agent/internal/adapters/natsx"
	"ransomware-shield/agent/internal/app"
)

// natsImage is the same pinned image the server integration tests use
// (nats-server 2.15.3). It is copied here on purpose: the agent never imports
// server code.
const natsImage = "nats:2-alpine@sha256:558394a23dd3c36f2d3a64b51865fd09908010e80a542cea5e75c2af543ed62a"

const natsConf = `server_name: agent-it
listen: 0.0.0.0:4222
websocket {
  listen: 0.0.0.0:8443
  tls {
    cert_file: "/etc/nats/server.pem"
    key_file: "/etc/nats/server.key"
    ca_file: "/etc/nats/agent-ca.pem"
    verify: true
  }
}
jetstream { store_dir: /data/jetstream }
operator: /etc/nats/auth/operator.jwt
include auth/system_account.conf
resolver { type: full, dir: /data/resolver, allow_delete: false, interval: "2m", timeout: "5s" }
include auth/resolver_preload.conf
`

// docker runs the docker CLI. Containers are created and copied into rather
// than bind mounted, so it works the same on Docker Desktop for Windows.
func docker(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker %s: %v\n%s", args[0], err, errb.String())
	}
	return strings.TrimSpace(out.String())
}

// startNATS runs nats-server with files placed under /etc/nats and returns
// the host addresses of its client and websocket listeners.
func startNATS(t *testing.T, files map[string][]byte) (tcp, ws string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	id := docker(t, "create", "--label", "shield-agent-it=1", "-p", "127.0.0.1::4222", "-p", "127.0.0.1::8443", natsImage, "--config", "/etc/nats/nats-server.conf")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	docker(t, "cp", dir+string(filepath.Separator)+".", id+":/etc/nats")
	docker(t, "start", id)
	deadline := time.Now().Add(30 * time.Second)
	logs := func() string { // nats-server logs to stderr
		out, _ := exec.Command("docker", "logs", id).CombinedOutput()
		return string(out)
	}
	for !strings.Contains(logs(), "Server is ready") {
		if time.Now().After(deadline) {
			t.Fatalf("nats not ready:\n%s", logs())
		}
		time.Sleep(200 * time.Millisecond)
	}
	hostPort := func(port string) string {
		return strings.TrimSpace(strings.Split(docker(t, "port", id, port), "\n")[0])
	}
	return hostPort("4222/tcp"), hostPort("8443/tcp")
}

// proxy is a TCP relay the test can cut, to force a reconnect without
// touching the server.
type proxy struct {
	ln      net.Listener
	target  string
	mu      sync.Mutex
	conns   []net.Conn
	blocked bool
}

func newProxy(t *testing.T, target string) *proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{ln: ln, target: target}
	t.Cleanup(func() { _ = ln.Close(); p.Cut() })
	go p.serve()
	return p
}

func (p *proxy) addr() string { return p.ln.Addr().String() }

func (p *proxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		blocked := p.blocked
		p.mu.Unlock()
		up, err := net.Dial("tcp", p.target)
		if blocked || err != nil {
			_ = c.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, c, up)
		p.mu.Unlock()
		go func() { _, _ = copyAll(up, c); _ = up.Close(); _ = c.Close() }()
		go func() { _, _ = copyAll(c, up); _ = up.Close(); _ = c.Close() }()
	}
}

// Cut drops every open connection.
func (p *proxy) Cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// Block makes new connections fail while on.
func (p *proxy) Block(on bool) {
	p.mu.Lock()
	p.blocked = on
	p.mu.Unlock()
}

func copyAll(dst, src net.Conn) (int64, error) {
	buf := make([]byte, 32<<10)
	var n int64
	for {
		r, err := src.Read(buf)
		if r > 0 {
			w, werr := dst.Write(buf[:r])
			n += int64(w)
			if werr != nil {
				return n, werr
			}
		}
		if err != nil {
			return n, err
		}
	}
}

// rig is a nats-server in operator mode with one tenant account and a
// TLS-with-client-cert websocket listener, like Caddy fronts in production.
type rig struct {
	tcpAddr   string
	proxy     *proxy
	serverPin string
	agentCA   *testCA
	tenant    nkeys.KeyPair
	tenantPub string
	operator  nkeys.KeyPair
	sys       nkeys.KeyPair
	sysConn   *nats.Conn
	js        nats.JetStreamContext
}

func startRig(t *testing.T) *rig {
	t.Helper()
	now := time.Now()
	r := &rig{}
	r.operator, _ = nkeys.CreateOperator()
	opPub, _ := r.operator.PublicKey()
	r.sys, _ = nkeys.CreateAccount()
	sysPub, _ := r.sys.PublicKey()
	r.tenant, _ = nkeys.CreateAccount()
	r.tenantPub, _ = r.tenant.PublicKey()

	oc := jwt.NewOperatorClaims(opPub)
	oc.Name, oc.SystemAccount, oc.IssuedAt = "it", sysPub, now.Unix()
	opJWT, err := oc.Encode(r.operator)
	if err != nil {
		t.Fatal(err)
	}
	sc := jwt.NewAccountClaims(sysPub)
	sc.Name, sc.IssuedAt = "SYS", now.Unix()
	sysJWT, err := sc.Encode(r.operator)
	if err != nil {
		t.Fatal(err)
	}

	serverCA := newCA(t, "server-ca")
	r.agentCA = newCA(t, "agent-ca")
	srv := serverCA.issue(t, "agents", x509.ExtKeyUsageServerAuth, []string{"localhost"}, net.ParseIP("127.0.0.1"))
	r.serverPin = app.SPKIPin(serverCA.cert)
	var ws string
	r.tcpAddr, ws = startNATS(t, map[string][]byte{
		"nats-server.conf":           []byte(natsConf),
		"server.pem":                 append(append([]byte{}, srv.certPEM...), serverCA.pem...),
		"server.key":                 srv.keyPEM,
		"agent-ca.pem":               r.agentCA.pem,
		"auth/operator.jwt":          []byte(opJWT + "\n"),
		"auth/system_account.conf":   []byte("system_account: " + sysPub + "\n"),
		"auth/resolver_preload.conf": []byte(fmt.Sprintf("resolver_preload: {\n  %s: %q\n}\n", sysPub, sysJWT)),
	})
	r.proxy = newProxy(t, ws)

	// System connection, to push account JWTs like the control plane does.
	r.sysConn = r.connectTCP(t, r.sys, nil, "$SYS")
	r.pushAccount(t, nil)

	// A full-rights user of the tenant account creates the EVENTS stream
	// (the ingest service does it in production) and reads it back.
	svc := r.connectTCP(t, r.tenant, nil, "")
	r.js, err = svc.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.js.AddStream(&nats.StreamConfig{Name: "EVENTS", Subjects: []string{"evt.>"}, Storage: nats.FileStorage,
		Duplicates: 2 * time.Minute}); err != nil {
		t.Fatalf("add stream: %v", err)
	}
	return r
}

// connectTCP connects over the plain client port as a user of acct. The
// system account user is issued by the operator-signed system account key.
func (r *rig) connectTCP(t *testing.T, acct nkeys.KeyPair, mutate func(*jwt.UserClaims), _ string) *nats.Conn {
	t.Helper()
	ukp, _ := nkeys.CreateUser()
	upub, _ := ukp.PublicKey()
	uc := jwt.NewUserClaims(upub)
	uc.IssuedAt = time.Now().Unix()
	if mutate != nil {
		mutate(uc)
	}
	token, err := uc.Encode(acct)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := ukp.Seed()
	nc, err := nats.Connect("nats://"+r.tcpAddr, nats.UserJWTAndSeed(token, string(seed)), nats.Timeout(5*time.Second))
	if err != nil {
		t.Fatalf("connect as service user: %v", err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// pushAccount signs the tenant account (optionally with a revocation list)
// and registers it in the full resolver.
func (r *rig) pushAccount(t *testing.T, revoke map[string]time.Time) {
	t.Helper()
	ac := jwt.NewAccountClaims(r.tenantPub)
	ac.Name, ac.IssuedAt = "tenant-a", time.Now().Unix()
	ac.Limits.JetStreamLimits = jwt.JetStreamLimits{DiskStorage: 1 << 30, Streams: 5, Consumer: 20}
	ac.Limits.DisallowBearer = true
	if len(revoke) > 0 {
		ac.Revocations = jwt.RevocationList{}
		for k, at := range revoke {
			ac.Revocations.Revoke(k, at)
		}
	}
	token, err := ac.Encode(r.operator)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := r.sysConn.Request("$SYS.REQ.CLAIMS.UPDATE", []byte(token), 5*time.Second)
	if err != nil {
		t.Fatalf("push account: %v", err)
	}
	var resp struct {
		Error *struct{ Description string } `json:"error"`
	}
	if json.Unmarshal(msg.Data, &resp) != nil || resp.Error != nil {
		t.Fatalf("push account refused: %s", msg.Data)
	}
}

// agentID is a fresh agent identity with the same permissions the server
// issues (natsx.IssueAgentUser on the server side).
type agentCreds struct {
	id    string
	pub   string
	creds *natsx.SealedCredentials
}

func (r *rig) newAgent(t *testing.T, id string, issuedAt time.Time, ttl time.Duration) agentCreds {
	t.Helper()
	ukp, _ := nkeys.CreateUser()
	upub, _ := ukp.PublicKey()
	uc := jwt.NewUserClaims(upub)
	uc.IssuedAt, uc.Expires = issuedAt.Unix(), issuedAt.Add(ttl).Unix()
	uc.Name = "agent-" + id
	uc.Pub.Allow.Add("evt."+id+".>", "hb."+id, "rpc.policy.get", "rpc.cmd.pending", "rpc.cert.renew")
	uc.Sub.Allow.Add("cmd."+id, "ctl.broadcast", "_INBOX."+id+".>")
	uc.Limits.Subs, uc.Limits.Payload = 16, 1<<20
	uc.AllowedConnectionTypes.Add(jwt.ConnectionTypeStandard, jwt.ConnectionTypeWebsocket)
	token, err := uc.Encode(r.tenant)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := ukp.Seed()
	var s fake.Sealer
	sealedSeed, _ := s.Seal(seed, installID)
	cert := r.agentCA.issue(t, id, x509.ExtKeyUsageClientAuth, nil)
	kder, _ := x509.MarshalECPrivateKey(cert.key)
	sealedKey, _ := s.Seal(kder, installID)
	return agentCreds{id: id, pub: upub, creds: &natsx.SealedCredentials{
		Sealer: s, InstallID: installID, JWT: token, CertPEM: string(cert.certPEM),
		SealedNKeySeed: sealedSeed, SealedTLSKey: sealedKey,
	}}
}

// connect opens the agent channel through the cuttable proxy.
func (r *rig) connect(t *testing.T, a agentCreds, onErr func(error)) *natsx.Conn {
	t.Helper()
	c, err := natsx.Connect(natsx.Config{
		URL: "wss://" + r.proxy.addr() + "/", CAPin: r.serverPin, AgentID: a.id, Creds: a.creds,
		ReconnectWait: 100 * time.Millisecond, OnAsyncError: onErr,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(c.Close)
	return c
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

var _ = context.Background
