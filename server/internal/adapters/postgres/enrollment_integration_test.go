//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/keyring"
	"ransomware-shield/server/internal/testutil"
)

type enrollEnv struct {
	owner, appdb *sql.DB
	st           *postgres.EnrollmentStore
	tenant       string
	actor        domain.Principal
}

// newEnrollEnv creates a provisioned tenant (sealed keys and policy v1 inserted as the owner).
func newEnrollEnv(t *testing.T) *enrollEnv {
	t.Helper()
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	tid, err := (&postgres.AuthStore{DB: appdb}).CreateTenant(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	return &enrollEnv{
		owner: owner, appdb: appdb, st: &postgres.EnrollmentStore{DB: appdb}, tenant: tid,
		actor: domain.Principal{UserID: "00000000-0000-4000-8000-000000000001", TenantID: tid, Role: domain.RoleOwner},
	}
}

func (e *enrollEnv) provision(t *testing.T, tenant string) {
	t.Helper()
	master, _ := keyring.New(1, map[int][]byte{1: make([]byte, 32)})
	key, err := pki.GenerateTenantKey()
	if err != nil {
		t.Fatal(err)
	}
	signing, err := key.Seal(master, tenant)
	if err != nil {
		t.Fatal(err)
	}
	op, err := natsx.NewOperator()
	if err != nil {
		t.Fatal(err)
	}
	acct, err := op.NewTenantAccount(tenant, t0)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := acct.SealSeed(master, tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO tenant_keys (tenant_id, signing_key_enc, nats_account_jwt, nats_account_seed_enc) VALUES ($1,$2,$3,$4)`,
			[]any{tenant, signing, acct.JWT, seed}},
		{`INSERT INTO policies (tenant_id, version, body) VALUES ($1, 1, '{"version":1}')`, []any{tenant}},
	} {
		if _, err := e.owner.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
}

func hashOf(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func (e *enrollEnv) count(t *testing.T, query string, args ...any) (n int) {
	t.Helper()
	if err := e.owner.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func okIssue(g domain.EnrollGrant) (domain.EnrollIssued, error) {
	return domain.EnrollIssued{CertSerial: "ab12", NATSUserPub: "UAAA", BreakglassHash: hashOf("secret-" + g.AgentID)}, nil
}

func TestCreateTokensStoresOnlyHashesAndAuditsWithoutTheToken(t *testing.T) {
	e := newEnrollEnv(t)
	ctx := context.Background()
	exp := t0.Add(72 * time.Hour)
	if err := e.st.CreateEnrollmentTokens(ctx, e.actor, [][]byte{hashOf("tok-1"), hashOf("tok-2")}, exp, "198.51.100.1"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM enrollment_tokens WHERE tenant_id=$1 AND used_at IS NULL AND expires_at=$2`, e.tenant, exp); n != 2 {
		t.Errorf("stored tokens = %d, want 2", n)
	}
	var payload, action string
	if err := e.owner.QueryRow(`SELECT action, payload::text FROM audit_log WHERE tenant_id=$1 AND action='enrollment_token_created'`, e.tenant).Scan(&action, &payload); err != nil {
		t.Fatalf("audit entry: %v", err)
	}
	if strings.Contains(payload, "tok-") || strings.Contains(payload, "token_hash") || !strings.Contains(payload, `"count": 2`) {
		t.Errorf("audit payload = %s", payload)
	}
	var chain postgres.ChainResult
	if err := postgres.WithTenantTx(ctx, e.appdb, e.tenant, func(tx *postgres.Tx) (err error) {
		chain, err = postgres.Auditor{}.VerifyChain(ctx, tx, e.tenant)
		return err
	}); err != nil || !chain.OK {
		t.Errorf("audit chain: %+v (%v)", chain, err)
	}
}

func TestSecondUseOfATokenFailsAndCreatesNoHost(t *testing.T) {
	e := newEnrollEnv(t)
	e.provision(t, e.tenant)
	ctx := context.Background()
	if err := e.st.CreateEnrollmentTokens(ctx, e.actor, [][]byte{hashOf("tok")}, t0.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	var grant domain.EnrollGrant
	err := e.st.Enroll(ctx, hashOf("tok"), t0, "pc-1", "198.51.100.9", func(g domain.EnrollGrant) (domain.EnrollIssued, error) {
		grant = g
		return okIssue(g)
	})
	if err != nil {
		t.Fatalf("first use: %v", err)
	}
	if grant.TenantID != e.tenant || grant.Policy.Version != 1 || len(grant.Keys.SigningKeyEnc) == 0 || grant.AgentID == "" {
		t.Errorf("grant = %+v", grant)
	}
	var cert, pub string
	var bg []byte
	if err := e.owner.QueryRow(`SELECT cert_serial, nats_user_pub, breakglass_hash FROM hosts WHERE id=$1 AND tenant_id=$2 AND hostname='pc-1'`,
		grant.AgentID, e.tenant).Scan(&cert, &pub, &bg); err != nil || cert != "ab12" || pub != "UAAA" || len(bg) != 32 {
		t.Fatalf("host row: %q %q %d (%v)", cert, pub, len(bg), err)
	}
	called := false
	err = e.st.Enroll(ctx, hashOf("tok"), t0, "pc-2", "", func(g domain.EnrollGrant) (domain.EnrollIssued, error) {
		called = true
		return okIssue(g)
	})
	if !errors.Is(err, domain.ErrNotFound) || called {
		t.Errorf("second use: err=%v issued=%v, want ErrNotFound and no issuance", err, called)
	}
	if n := e.count(t, `SELECT count(*) FROM hosts`); n != 1 {
		t.Errorf("hosts = %d, want 1", n)
	}
	if n := e.count(t, `SELECT count(*) FROM audit_log WHERE action='agent_enrolled'`); n != 1 {
		t.Errorf("agent_enrolled audit entries = %d, want 1", n)
	}
}

func TestExpiredAndUnknownTokensFailTheSameWayAndCreateNoHost(t *testing.T) {
	e := newEnrollEnv(t)
	e.provision(t, e.tenant)
	ctx := context.Background()
	if err := e.st.CreateEnrollmentTokens(ctx, e.actor, [][]byte{hashOf("old")}, t0.Add(72*time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string][]byte{"expired": hashOf("old"), "unknown": hashOf("nope")} {
		err := e.st.Enroll(ctx, h, t0.Add(72*time.Hour+time.Second), "pc", "", okIssue)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: err = %v, want ErrNotFound", name, err)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM hosts`); n != 0 {
		t.Errorf("hosts = %d, want 0", n)
	}
	// An expired token is not burned by the failed attempt.
	if n := e.count(t, `SELECT count(*) FROM enrollment_tokens WHERE used_at IS NOT NULL`); n != 0 {
		t.Errorf("used tokens = %d, want 0", n)
	}
}

func TestConcurrentEnrollmentWithOneTokenLeavesOneHost(t *testing.T) {
	e := newEnrollEnv(t)
	e.provision(t, e.tenant)
	ctx := context.Background()
	if err := e.st.CreateEnrollmentTokens(ctx, e.actor, [][]byte{hashOf("race")}, t0.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	var wins, notFound atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch err := e.st.Enroll(ctx, hashOf("race"), t0, "pc", "", okIssue); {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, domain.ErrNotFound):
				notFound.Add(1)
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || notFound.Load() != 19 {
		t.Errorf("wins=%d notFound=%d, want 1 and 19", wins.Load(), notFound.Load())
	}
	if n := e.count(t, `SELECT count(*) FROM hosts`); n != 1 {
		t.Errorf("hosts = %d, want exactly 1", n)
	}
}

func TestFailedIssuanceGivesTheTokenBack(t *testing.T) {
	e := newEnrollEnv(t)
	e.provision(t, e.tenant)
	ctx := context.Background()
	if err := e.st.CreateEnrollmentTokens(ctx, e.actor, [][]byte{hashOf("tok")}, t0.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("issuing failed")
	if err := e.st.Enroll(ctx, hashOf("tok"), t0, "pc", "", func(domain.EnrollGrant) (domain.EnrollIssued, error) { return domain.EnrollIssued{}, boom }); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the issuance error", err)
	}
	if n := e.count(t, `SELECT count(*) FROM hosts`); n != 0 {
		t.Errorf("hosts = %d after a failed issuance", n)
	}
	if err := e.st.Enroll(ctx, hashOf("tok"), t0, "pc", "", okIssue); err != nil {
		t.Errorf("retry after a failed issuance: %v", err)
	}
}

func TestUnprovisionedTenantCannotEnrollAndKeepsTheToken(t *testing.T) {
	e := newEnrollEnv(t) // no provision
	ctx := context.Background()
	if err := e.st.CreateEnrollmentTokens(ctx, e.actor, [][]byte{hashOf("tok")}, t0.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Enroll(ctx, hashOf("tok"), t0, "pc", "", okIssue); !errors.Is(err, domain.ErrTenantNotProvisioned) {
		t.Errorf("err = %v, want ErrTenantNotProvisioned", err)
	}
	if n := e.count(t, `SELECT count(*) FROM enrollment_tokens WHERE used_at IS NOT NULL`); n != 0 {
		t.Error("the token must not be consumed when the tenant cannot enroll hosts")
	}
}

func TestEnrollmentHostBelongsToTheTenantOfTheTokenOnly(t *testing.T) {
	e := newEnrollEnv(t)
	other, err := (&postgres.AuthStore{DB: e.appdb}).CreateTenant(context.Background(), "b")
	if err != nil {
		t.Fatal(err)
	}
	e.provision(t, e.tenant)
	e.provision(t, other)
	ctx := context.Background()
	if err := e.st.CreateEnrollmentTokens(ctx, domain.Principal{UserID: e.actor.UserID, TenantID: other, Role: domain.RoleOwner}, [][]byte{hashOf("b-tok")}, t0.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Enroll(ctx, hashOf("b-tok"), t0, "pc", "", okIssue); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM hosts WHERE tenant_id=$1`, other); n != 1 {
		t.Errorf("tenant b hosts = %d, want 1", n)
	}
	if n := e.count(t, `SELECT count(*) FROM hosts WHERE tenant_id=$1`, e.tenant); n != 0 {
		t.Errorf("tenant a hosts = %d, want 0", n)
	}
}
