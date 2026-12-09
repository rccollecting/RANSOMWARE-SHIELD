package natsx

import (
	"crypto/rand"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"ransomware-shield/server/internal/keyring"
)

var now = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func newOperator(t *testing.T) *Operator {
	t.Helper()
	op, err := NewOperator()
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func userPub(t *testing.T) string {
	t.Helper()
	kp, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := kp.PublicKey()
	return pub
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

func TestAgentUserHasOnlyItsOwnSubjects(t *testing.T) {
	t.Parallel()
	acc, err := newOperator(t).NewTenantAccount("t-1", now)
	if err != nil {
		t.Fatal(err)
	}
	token, err := acc.IssueAgentUser("a-1", userPub(t), now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, err := jwt.DecodeUserClaims(token)
	if err != nil {
		t.Fatal(err)
	}
	wantPub := []string{"evt.a-1.>", "hb.a-1", "rpc.cert.renew", "rpc.cmd.pending", "rpc.policy.get"}
	wantSub := []string{"_INBOX.a-1.>", "cmd.a-1", "ctl.broadcast"}
	if got := sorted(c.Pub.Allow); !reflect.DeepEqual(got, wantPub) {
		t.Errorf("pub allow = %v, want %v", got, wantPub)
	}
	if got := sorted(c.Sub.Allow); !reflect.DeepEqual(got, wantSub) {
		t.Errorf("sub allow = %v, want %v", got, wantSub)
	}
	if c.Resp != nil {
		t.Errorf("agent must not get implicit reply permissions: %+v", c.Resp)
	}
	if c.BearerToken {
		t.Error("bearer token must be disallowed on the user")
	}
	if c.Issuer != acc.PublicKey() {
		t.Error("user JWT not issued by the tenant account key")
	}
}

func TestAgentUserTriangulatesOnAnotherAgent(t *testing.T) {
	t.Parallel()
	acc, _ := newOperator(t).NewTenantAccount("t-1", now)
	token, err := acc.IssueAgentUser("host-42", userPub(t), now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := jwt.DecodeUserClaims(token)
	if !reflect.DeepEqual(sorted(c.Sub.Allow), []string{"_INBOX.host-42.>", "cmd.host-42", "ctl.broadcast"}) {
		t.Errorf("sub allow = %v", c.Sub.Allow)
	}
}

func TestAgentUserExpiresShortAndTTLIsCapped(t *testing.T) {
	t.Parallel()
	acc, _ := newOperator(t).NewTenantAccount("t-1", now)
	token, err := acc.IssueAgentUser("a-1", userPub(t), now, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := jwt.DecodeUserClaims(token)
	if c.Expires != now.Add(2*time.Hour).Unix() {
		t.Errorf("exp = %d, want %d", c.Expires, now.Add(2*time.Hour).Unix())
	}
	for _, ttl := range []time.Duration{0, -time.Hour, MaxUserTTL + time.Second} {
		if _, err := acc.IssueAgentUser("a-1", userPub(t), now, ttl); err == nil {
			t.Errorf("ttl %v accepted", ttl)
		}
	}
}

func TestAgentUserRejectsIdsThatWidenSubjects(t *testing.T) {
	t.Parallel()
	acc, _ := newOperator(t).NewTenantAccount("t-1", now)
	for _, id := range []string{"", "*", ">", "a.b", "a b", "a-1.>", "a\n", "_INBOX"} {
		if _, err := acc.IssueAgentUser(id, userPub(t), now, time.Hour); err == nil {
			t.Errorf("agent id %q accepted", id)
		}
	}
}

func TestAgentUserRejectsNonUserKey(t *testing.T) {
	t.Parallel()
	acc, _ := newOperator(t).NewTenantAccount("t-1", now)
	other, _ := nkeys.CreateAccount()
	pub, _ := other.PublicKey()
	if _, err := acc.IssueAgentUser("a-1", pub, now, time.Hour); err == nil {
		t.Error("an account key was accepted as a user key")
	}
	if _, err := acc.IssueAgentUser("a-1", "not-a-key", now, time.Hour); err == nil {
		t.Error("garbage accepted as a user key")
	}
}

func TestTenantAccountIsIsolatedAndDisallowsBearer(t *testing.T) {
	t.Parallel()
	op := newOperator(t)
	a, err := op.NewTenantAccount("t-1", now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := op.NewTenantAccount("t-2", now)
	if a.PublicKey() == b.PublicKey() {
		t.Fatal("tenants share an account key")
	}
	c, err := jwt.DecodeAccountClaims(a.JWT)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Limits.DisallowBearer {
		t.Error("account must disallow bearer tokens")
	}
	if c.Limits.Imports != 0 || c.Limits.Exports != 0 || len(c.Imports) != 0 || len(c.Exports) != 0 {
		t.Error("tenant account must not import or export anything")
	}
	if c.Limits.DiskStorage <= 0 {
		t.Error("tenant account needs JetStream storage for its EVENTS stream")
	}
	if c.Issuer != op.PublicKey() {
		t.Error("account not signed by the operator")
	}
}

func TestSystemAndShieldAccounts(t *testing.T) {
	t.Parallel()
	op := newOperator(t)
	sys, err := op.NewSystemAccount(now)
	if err != nil {
		t.Fatal(err)
	}
	shield, err := op.NewShieldAccount(now)
	if err != nil {
		t.Fatal(err)
	}
	sc, _ := jwt.DecodeAccountClaims(shield.JWT)
	yc, _ := jwt.DecodeAccountClaims(sys.JWT)
	if sc.Name != "SHIELD" || !sc.Limits.IsJSEnabled() {
		t.Errorf("SHIELD account = %q, js=%v", sc.Name, sc.Limits.IsJSEnabled())
	}
	if yc.Limits.IsJSEnabled() {
		t.Error("system account must not have JetStream")
	}
	opJWT, err := op.JWT(sys.PublicKey(), now)
	if err != nil {
		t.Fatal(err)
	}
	oc, err := jwt.DecodeOperatorClaims(opJWT)
	if err != nil {
		t.Fatal(err)
	}
	if oc.SystemAccount != sys.PublicKey() || oc.Subject != op.PublicKey() {
		t.Errorf("operator claims = %+v", oc)
	}
}

func TestAccountSeedSealedPerOwner(t *testing.T) {
	t.Parallel()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	master, err := keyring.New(1, map[int][]byte{1: raw})
	if err != nil {
		t.Fatal(err)
	}
	acc, _ := newOperator(t).NewTenantAccount("t-1", now)
	sealed, err := acc.SealSeed(master, "t-1")
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadAccount(acc.JWT, sealed, master, "t-1")
	if err != nil {
		t.Fatal(err)
	}
	if back.PublicKey() != acc.PublicKey() {
		t.Error("loaded account has another key")
	}
	if _, err := LoadAccount(acc.JWT, sealed, master, "t-2"); err == nil {
		t.Error("tenant t-1 account seed loaded as t-2")
	}
}
