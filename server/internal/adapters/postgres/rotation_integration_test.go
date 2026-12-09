//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/keyring"
	"ransomware-shield/server/internal/testutil"
)

var rotNow = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

type rotEnv struct {
	owner              *sql.DB
	dir                string
	oldRaw, newRaw     []byte
	oldRing, bothRing  *keyring.Ring
	newOnly, oldOnly   *keyring.Ring
	tenantA, tenantB   string
	totpA, totpB, pend string // user ids
}

func rawKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func ring(t *testing.T, current int, keys map[int][]byte) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(current, keys)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// legacyKeySeal is the pre-versioning pki format: nonce || GCM(aad).
func legacyKeySeal(t *testing.T, key []byte, purpose pki.Purpose, tenant string, pt []byte) []byte {
	t.Helper()
	b, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(b)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	aad := fmt.Sprintf("shield-key-v1|%d:%s|%d:%s", len(purpose), purpose, len(tenant), tenant)
	return gcm.Seal(nonce, nonce, pt, []byte(aad))
}

func newRotEnv(t *testing.T) *rotEnv {
	t.Helper()
	owner, _ := testutil.MigratedDB(t)
	ctx := context.Background()
	e := &rotEnv{owner: owner, dir: t.TempDir(), oldRaw: rawKey(t), newRaw: rawKey(t)}
	e.oldRing = ring(t, 1, map[int][]byte{1: e.oldRaw})
	e.bothRing = ring(t, 2, map[int][]byte{1: e.oldRaw, 2: e.newRaw})
	e.newOnly = ring(t, 2, map[int][]byte{2: e.newRaw})
	e.oldOnly = ring(t, 1, map[int][]byte{1: e.oldRaw})
	if err := pki.Init(e.dir, e.oldRing, pki.InitOptions{Env: "production", Now: rotNow}); err != nil {
		t.Fatal(err)
	}

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(owner.QueryRowContext(ctx, `INSERT INTO tenants (name) VALUES ('a') RETURNING id::text`).Scan(&e.tenantA))
	must(owner.QueryRowContext(ctx, `INSERT INTO tenants (name) VALUES ('b') RETURNING id::text`).Scan(&e.tenantB))

	keyA, err := pki.GenerateTenantKey()
	must(err)
	sealedA, err := keyA.Seal(e.oldRing, e.tenantA) // versioned v1
	must(err)
	natsA, err := pki.SealKey(e.oldRing, pki.PurposeNATSAccount, e.tenantA, []byte("nats-seed-a")) // versioned v1
	must(err)
	_, err = owner.ExecContext(ctx, `INSERT INTO tenant_keys (tenant_id, signing_key_enc, nats_account_jwt, nats_account_seed_enc) VALUES ($1, $2, 'jwt', $3)`, e.tenantA, sealedA, natsA)
	must(err)
	// Tenant B keeps a value from before key versioning: it must be migrated.
	seedB, err := pki.OpenKey(e.oldRing, pki.PurposeTenantSigning, e.tenantA, sealedA)
	must(err)
	_, err = owner.ExecContext(ctx, `INSERT INTO tenant_keys (tenant_id, signing_key_enc, nats_account_jwt, nats_account_seed_enc) VALUES ($1, $2, 'jwt', $3)`,
		e.tenantB, legacyKeySeal(t, e.oldRaw, pki.PurposeTenantSigning, e.tenantB, seedB),
		legacyKeySeal(t, e.oldRaw, pki.PurposeNATSAccount, e.tenantB, []byte("nats-seed-b")))
	must(err)

	insUser := func(email string, col string, v []byte) string {
		var id string
		must(owner.QueryRowContext(ctx, `INSERT INTO users (tenant_id, email, password_hash, role) VALUES ($1, $2, 'h', 'viewer') RETURNING id::text`, e.tenantA, email).Scan(&id))
		_, err := owner.ExecContext(ctx, `UPDATE users SET `+col+` = $2 WHERE id = $1`, id, v)
		must(err)
		return id
	}
	e.totpA = insUser("a@x.test", "totp_secret_enc", nil)
	v1, err := e.oldRing.Seal(app.TOTPContext(e.totpA), []byte("SECRET-A"))
	must(err)
	_, err = owner.ExecContext(ctx, `UPDATE users SET totp_secret_enc = $2 WHERE id = $1`, e.totpA, v1)
	must(err)
	e.totpB = insUser("b@x.test", "totp_secret_enc", nil)
	legacy, err := app.Seal(e.oldRaw, []byte("SECRET-B")) // unversioned, no AAD
	must(err)
	_, err = owner.ExecContext(ctx, `UPDATE users SET totp_secret_enc = $2 WHERE id = $1`, e.totpB, legacy)
	must(err)
	e.pend = insUser("c@x.test", "totp_pending_enc", nil)
	pv, err := e.oldRing.Seal(app.TOTPContext(e.pend), []byte("SECRET-C"))
	must(err)
	_, err = owner.ExecContext(ctx, `UPDATE users SET totp_pending_enc = $2 WHERE id = $1`, e.pend, pv)
	must(err)
	return e
}

func (e *rotEnv) rotator() postgres.Rotator {
	return postgres.Rotator{DB: e.owner, Keys: e.bothRing, SecretsDir: e.dir, TOTPContext: app.TOTPContext, BatchSize: 1}
}

func (e *rotEnv) auditActions(t *testing.T) []string {
	t.Helper()
	rows, err := e.owner.Query(`SELECT action FROM audit_log WHERE tenant_id IS NULL AND action LIKE 'master_key_rotation_%' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func TestRotateMasterReencryptsEverythingAndAgentsKeepWorking(t *testing.T) {
	e := newRotEnv(t)
	ctx := context.Background()

	// State an agent depends on, captured before the rotation.
	issuing, root, err := pki.LoadIssuing(e.dir, e.oldRing)
	if err != nil {
		t.Fatal(err)
	}
	agentKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert, err := issuing.IssueAgentCert("t-1", "a-1", &agentKey.PublicKey, rotNow)
	if err != nil {
		t.Fatal(err)
	}
	issuingCrtBefore, _ := os.ReadFile(filepath.Join(e.dir, pki.FileIssuingCert))
	var sealedA []byte
	if err := e.owner.QueryRow(`SELECT signing_key_enc FROM tenant_keys WHERE tenant_id = $1`, e.tenantA).Scan(&sealedA); err != nil {
		t.Fatal(err)
	}
	keyBefore, _ := pki.LoadTenantKey(e.oldRing, e.tenantA, sealedA)
	payload := pki.SignedPayload{Kind: "policy", TenantID: "t-1", Target: "*", Seq: 7, IssuedAt: rotNow, ExpiresAt: rotNow.Add(time.Hour)}
	envBefore, err := keyBefore.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}

	res, err := e.rotator().Run(ctx)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if res.Resealed != 9 { // 3 TOTP values + 2 signing keys + 2 NATS seeds + the root and issuing key files
		t.Fatalf("resealed = %d, want 9", res.Resealed)
	}

	// Everything in the database is at v2 and the old key opens none of it.
	var notV2 int
	if err := e.owner.QueryRow(`SELECT
	  (SELECT count(*) FROM users WHERE totp_secret_enc IS NOT NULL AND substring(totp_secret_enc from 1 for 3) <> '\x76323a') +
	  (SELECT count(*) FROM users WHERE totp_pending_enc IS NOT NULL AND substring(totp_pending_enc from 1 for 3) <> '\x76323a') +
	  (SELECT count(*) FROM tenant_keys WHERE substring(signing_key_enc from 1 for 3) <> '\x76323a'
	     OR substring(nats_account_seed_enc from 1 for 3) <> '\x76323a')`).Scan(&notV2); err != nil || notV2 != 0 {
		t.Fatalf("values not at v2 = %d (%v)", notV2, err)
	}
	var tb []byte
	_ = e.owner.QueryRow(`SELECT signing_key_enc FROM tenant_keys WHERE tenant_id = $1`, e.tenantB).Scan(&tb)
	var ta, tc, tp []byte
	_ = e.owner.QueryRow(`SELECT signing_key_enc FROM tenant_keys WHERE tenant_id = $1`, e.tenantA).Scan(&ta)
	_ = e.owner.QueryRow(`SELECT totp_secret_enc FROM users WHERE id = $1`, e.totpA).Scan(&tc)
	_ = e.owner.QueryRow(`SELECT totp_pending_enc FROM users WHERE id = $1`, e.pend).Scan(&tp)
	for name, v := range map[string][]byte{"tenant a key": ta, "tenant b key": tb} {
		if _, err := pki.OpenKey(e.oldOnly, pki.PurposeTenantSigning, map[string]string{"tenant a key": e.tenantA, "tenant b key": e.tenantB}[name], v); err == nil {
			t.Errorf("old key still opens %s", name)
		}
	}
	for name, c := range map[string]struct {
		v  []byte
		id string
	}{"totp": {tc, e.totpA}, "pending": {tp, e.pend}} {
		if _, _, err := e.oldOnly.Open(app.TOTPContext(c.id), nil, c.v); err == nil {
			t.Errorf("old key still opens %s", name)
		}
	}
	if secret, _, err := e.newOnly.Open(app.TOTPContext(e.totpA), nil, tc); err != nil || string(secret) != "SECRET-A" {
		t.Errorf("new key must open the TOTP secret: %q %v", secret, err)
	}
	var tl []byte
	_ = e.owner.QueryRow(`SELECT totp_secret_enc FROM users WHERE id = $1`, e.totpB).Scan(&tl)
	if secret, _, err := e.newOnly.Open(app.TOTPContext(e.totpB), nil, tl); err != nil || string(secret) != "SECRET-B" {
		t.Errorf("legacy value must be migrated and open with the new key: %q %v", secret, err)
	}

	var natsSeedA []byte
	_ = e.owner.QueryRow(`SELECT nats_account_seed_enc FROM tenant_keys WHERE tenant_id = $1`, e.tenantA).Scan(&natsSeedA)
	if _, err := pki.OpenKey(e.oldOnly, pki.PurposeNATSAccount, e.tenantA, natsSeedA); err == nil {
		t.Error("old key still opens the NATS account seed")
	}
	if seed, err := pki.OpenKey(e.newOnly, pki.PurposeNATSAccount, e.tenantA, natsSeedA); err != nil || string(seed) != "nats-seed-a" {
		t.Errorf("new key must open the NATS seed: %q %v", seed, err)
	}

	// The CA key files: re-encrypted, old key useless, certificates untouched.
	if _, _, err := pki.LoadIssuing(e.dir, e.oldOnly); err == nil {
		t.Error("old key still loads the issuing CA")
	}
	issuingAfter, rootAfter, err := pki.LoadIssuing(e.dir, e.newOnly)
	if err != nil {
		t.Fatalf("new key must load the issuing CA: %v", err)
	}
	issuingCrtAfter, _ := os.ReadFile(filepath.Join(e.dir, pki.FileIssuingCert))
	if !bytes.Equal(issuingCrtBefore, issuingCrtAfter) {
		t.Error("issuing certificate changed: agents would notice")
	}
	if _, err := pki.NewVerifier(rootAfter, issuingAfter.Cert, nil).Verify(cert, rotNow.Add(time.Hour)); err != nil {
		t.Errorf("a certificate issued before the rotation no longer verifies: %v", err)
	}
	if !root.Equal(rootAfter) {
		t.Error("root certificate changed")
	}
	if rk, err := os.ReadFile(filepath.Join(e.dir, pki.FileRootKey)); err != nil || !bytes.HasPrefix(rk, []byte("v2:")) {
		t.Errorf("root key file not re-encrypted: %v", err)
	}
	if _, err := issuingAfter.IssueAgentCert("t-1", "a-2", &agentKey.PublicKey, rotNow); err != nil {
		t.Errorf("issuing with the re-encrypted CA key: %v", err)
	}

	// Signatures are identical: Ed25519 is deterministic, the agent sees the same bytes.
	var sealedAfter []byte
	_ = e.owner.QueryRow(`SELECT signing_key_enc FROM tenant_keys WHERE tenant_id = $1`, e.tenantA).Scan(&sealedAfter)
	keyAfter, err := pki.LoadTenantKey(e.newOnly, e.tenantA, sealedAfter)
	if err != nil {
		t.Fatal(err)
	}
	envAfter, _ := keyAfter.Sign(payload)
	if !bytes.Equal(envBefore, envAfter) || keyAfter.Kid() != keyBefore.Kid() {
		t.Error("the tenant signing key or its signatures changed")
	}

	// Audit: started and completed, no key material.
	if got := strings.Join(e.auditActions(t), ","); got != "master_key_rotation_started,master_key_rotation_completed" {
		t.Errorf("audit actions = %s", got)
	}
	var payloads string
	_ = e.owner.QueryRow(`SELECT string_agg(payload::text, ' ') FROM audit_log WHERE tenant_id IS NULL`).Scan(&payloads)
	for _, secret := range [][]byte{e.oldRaw, e.newRaw} {
		for _, enc := range []string{base64.StdEncoding.EncodeToString(secret), hex.EncodeToString(secret), base64.RawStdEncoding.EncodeToString(secret)} {
			if strings.Contains(payloads, enc) {
				t.Error("key material in an audit payload")
			}
		}
	}

	// Idempotent: nothing left to do, still audited.
	res2, err := e.rotator().Run(ctx)
	if err != nil || res2.Resealed != 0 {
		t.Fatalf("second run: %+v %v, want 0 resealed", res2, err)
	}
	if n := len(e.auditActions(t)); n != 4 {
		t.Errorf("audit entries after rerun = %d, want 4", n)
	}
}

func TestRotateMasterIsResumableAfterAFailureMidWay(t *testing.T) {
	e := newRotEnv(t)
	ctx := context.Background()
	// Poison the later tenant key so the run fails after earlier batches committed.
	var poisoned string
	var good []byte
	if err := e.owner.QueryRow(`SELECT tenant_id::text, signing_key_enc FROM tenant_keys ORDER BY tenant_id DESC LIMIT 1`).Scan(&poisoned, &good); err != nil {
		t.Fatal(err)
	}
	if _, err := e.owner.Exec(`UPDATE tenant_keys SET signing_key_enc = '\xdeadbeef' WHERE tenant_id = $1`, poisoned); err != nil {
		t.Fatal(err)
	}

	if _, err := e.rotator().Run(ctx); err == nil {
		t.Fatal("expected the poisoned value to fail the rotation")
	}
	var done int
	_ = e.owner.QueryRow(`SELECT count(*) FROM users WHERE substring(totp_secret_enc from 1 for 3) = '\x76323a'`).Scan(&done)
	if done == 0 {
		t.Error("earlier batches were rolled back: progress must survive")
	}
	var status string
	_ = e.owner.QueryRow(`SELECT status FROM master_key_rotations ORDER BY id DESC LIMIT 1`).Scan(&status)
	if status != "failed" {
		t.Errorf("rotation status = %q, want failed", status)
	}
	if got := strings.Join(e.auditActions(t), ","); got != "master_key_rotation_started,master_key_rotation_failed" {
		t.Errorf("audit actions = %s", got)
	}

	if _, err := e.owner.Exec(`UPDATE tenant_keys SET signing_key_enc = $2 WHERE tenant_id = $1`, poisoned, good); err != nil {
		t.Fatal(err)
	}
	res, err := e.rotator().Run(ctx)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if res.Resealed == 0 {
		t.Error("resume did nothing")
	}
	if _, _, err := pki.LoadIssuing(e.dir, e.newOnly); err != nil {
		t.Errorf("CA not re-encrypted after resume: %v", err)
	}
	var running int
	_ = e.owner.QueryRow(`SELECT count(*) FROM master_key_rotations WHERE status = 'running'`).Scan(&running)
	if running != 0 {
		t.Errorf("%d rotations left running", running)
	}
}

func TestRotateMasterWithoutThePreviousKeyChangesNothing(t *testing.T) {
	e := newRotEnv(t)
	r := e.rotator()
	r.Keys = e.newOnly // operator forgot SHIELD_MASTER_KEY_PREVIOUS_FILE
	if _, err := r.Run(context.Background()); err == nil {
		t.Fatal("rotation without the previous key must fail")
	}
	if _, _, err := pki.LoadIssuing(e.dir, e.oldOnly); err != nil {
		t.Errorf("CA changed by a failed rotation: %v", err)
	}
}
