//go:build integration

package app_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nkeys"

	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/keyring"
	"ransomware-shield/server/internal/testutil"
)

func TestEnrollEndpointConcurrentUseOfOneTokenLeavesOneHost(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	now := time.Now().UTC()
	master, _ := keyring.New(1, map[int][]byte{1: make([]byte, 32)})

	st := &postgres.EnrollmentStore{DB: appdb}
	tid, err := (&postgres.AuthStore{DB: appdb}).CreateTenant(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := pki.GenerateTenantKey()
	signing, _ := key.Seal(master, tid)
	op, _ := natsx.NewOperator()
	acct, _ := op.NewTenantAccount(tid, now)
	seed, _ := acct.SealSeed(master, tid)
	if _, err := owner.Exec(`INSERT INTO tenant_keys (tenant_id, signing_key_enc, nats_account_jwt, nats_account_seed_enc) VALUES ($1,$2,$3,$4)`,
		tid, signing, acct.JWT, seed); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(`INSERT INTO policies (tenant_id, version, body) VALUES ($1, 1, '{"version":1}')`, tid); err != nil {
		t.Fatal(err)
	}
	root, _ := pki.NewRootCA(now)
	issuing, _ := pki.NewIssuingCA(root, now)

	// Token created through the same code path as the console endpoint.
	auth := &app.Auth{Now: time.Now}
	mux := http.NewServeMux()
	(&app.Enrollment{Auth: auth, Tokens: st, Now: time.Now, Enroll: &app.AgentEnroller{
		Store: st, CA: issuing, Root: root.Cert, Keys: master, Now: time.Now, AgentsURL: "wss://agents.test",
	}}).Routes(mux)
	token := "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
	h := sha256.Sum256([]byte(token))
	sum := h[:]
	if err := st.CreateEnrollmentTokens(ctx, domain.Principal{UserID: "00000000-0000-4000-8000-000000000001", TenantID: tid, Role: domain.RoleOwner},
		[][]byte{sum}, now.Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}

	var ok, rejected atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 15; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc"}}, k)
			kp, _ := nkeys.CreateUser()
			pub, _ := kp.PublicKey()
			body, _ := json.Marshal(map[string]string{
				"token": token, "nkey_pub": pub, "hostname": "pc",
				"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
			})
			req := httptest.NewRequest("POST", "/api/v1/agent/enroll", bytes.NewReader(body))
			req.RemoteAddr = "198.51.100.5:1"
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			switch rec.Code {
			case 200:
				ok.Add(1)
			case 401:
				rejected.Add(1)
			default:
				t.Errorf("status %d: %s", rec.Code, strings.TrimSpace(rec.Body.String()))
			}
		}()
	}
	wg.Wait()
	var hosts int
	if err := owner.QueryRow(`SELECT count(*) FROM hosts`).Scan(&hosts); err != nil {
		t.Fatal(err)
	}
	if ok.Load() != 1 || rejected.Load() != 14 || hosts != 1 {
		t.Errorf("ok=%d rejected=%d hosts=%d, want 1, 14, 1", ok.Load(), rejected.Load(), hosts)
	}
}
