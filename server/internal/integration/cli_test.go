//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// `shieldd enroll-token create`: tokens del tenant pedido, auditados como
// "cli", que enrolan una sola vez.
func TestEnrollTokenCLI(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	name := "Cliente CLI " + randHex(3)
	tn := newTenant(t, e.svc, name, "owner@cli-"+randHex(3)+".test")

	if _, err := e.svc.CreateEnrollmentTokensCLI(ctx, "no existe "+randHex(3), 1, 1, ""); err == nil {
		t.Fatal("tenant inexistente: se esperaba error")
	}
	if _, err := e.svc.CreateEnrollmentTokensCLI(ctx, name, 0, 1, ""); err == nil {
		t.Fatal("count 0: se esperaba error")
	}
	if _, err := e.svc.CreateEnrollmentTokensCLI(ctx, name, 1, 73, ""); err == nil {
		t.Fatal("ttl 73 h: se esperaba error")
	}
	toks, err := e.svc.CreateEnrollmentTokensCLI(ctx, strings.ToUpper(name), 2, 1, "servidor")
	if err != nil {
		t.Fatal(err)
	}
	if len(toks) != 2 || !strings.HasPrefix(toks[0].Token, "st1_") {
		t.Fatalf("tokens inesperados: %+v", toks)
	}

	_, csr := newCSR(t)
	req := shieldv1.EnrollRequest{Token: toks[0].Token, CSRPEM: csr, Hostname: "SRV-CLI", OSVersion: "10.0", AgentVersion: "0.1.0", MachineID: randHex(8)}
	resp, err := e.svc.Enroll(ctx, req, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if resp.TenantID != tn.ID {
		t.Fatalf("enroló en el tenant %s, se esperaba %s", resp.TenantID, tn.ID)
	}
	_, csr2 := newCSR(t)
	req.CSRPEM = csr2
	if _, err := e.svc.Enroll(ctx, req, "127.0.0.2"); err == nil {
		t.Fatal("token reusado: se esperaba error")
	}

	var page []domain.AuditEntry
	if err := appDB.WithTenant(ctx, tn.ID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		page, err = tx.ListAudit(ctx, 100)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range page {
		if a.Action == "enrollment_tokens_created" && a.Actor == "cli" {
			found = true
			if strings.Contains(string(a.Payload), toks[0].Token) {
				t.Fatal("la auditoría contiene el valor del token")
			}
		}
	}
	if !found {
		t.Fatal("falta la entrada de auditoría del actor cli")
	}
}
