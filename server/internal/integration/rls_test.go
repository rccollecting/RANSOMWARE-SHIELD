//go:build integration

package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

type tenantTable struct {
	name        string
	isPartition bool
	rls, force  bool
	policies    int
}

// tenantTables recorre el catálogo: toda tabla del esquema public con
// columna tenant_id (y la tabla tenants).
func tenantTables(t *testing.T) []tenantTable {
	t.Helper()
	c := ownerConn(t)
	rows, err := c.Query(context.Background(), `
		SELECT c.relname, c.relispartition, c.relrowsecurity, c.relforcerowsecurity,
		       (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
		  AND (c.relname = 'tenants' OR EXISTS (SELECT 1 FROM pg_attribute a
		       WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped))
		ORDER BY c.relname`)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (tenantTable, error) {
		var tt tenantTable
		err := r.Scan(&tt.name, &tt.isPartition, &tt.rls, &tt.force, &tt.policies)
		return tt, err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRLSForcedOnEveryTenantTable(t *testing.T) {
	tables := tenantTables(t)
	seen := map[string]bool{}
	for _, tt := range tables {
		seen[tt.name] = true
		if !tt.rls || !tt.force {
			t.Errorf("%s: RLS habilitada=%v forzada=%v (tienen que ser las dos)", tt.name, tt.rls, tt.force)
		}
		if !tt.isPartition && tt.policies == 0 {
			t.Errorf("%s: sin política de aislamiento", tt.name)
		}
	}
	for _, want := range []string{"tenants", "users", "sessions", "hosts", "enrollment_tokens", "tenant_keys", "policies",
		"allowlist_entries", "event_ids", "signals", "decisions", "incidents", "incident_events", "alerts", "agent_audit",
		"commands", "audit_log"} {
		if !seen[want] {
			t.Errorf("falta la tabla %s en el catálogo", want)
		}
	}
	c := ownerConn(t)
	var super, bypass bool
	if err := c.QueryRow(context.Background(), "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'shield_app'").Scan(&super, &bypass); err != nil {
		t.Fatal(err)
	}
	if super || bypass {
		t.Fatal("shield_app no puede ser superusuario ni tener BYPASSRLS")
	}
}

func newTenant(t *testing.T, svc *app.Services, name, email string) domain.Tenant {
	t.Helper()
	tn, err := svc.CreateTenant(context.Background(), nil, app.NewTenantInput{Name: name, OwnerEmail: email, OwnerPassword: "contraseña-de-prueba-1"})
	if err != nil {
		t.Fatal(err)
	}
	return tn
}

func TestCrossTenantIsolation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := newTenant(t, e.svc, "Tenant A", "owner@a-"+randHex(3)+".test")
	b := newTenant(t, e.svc, "Tenant B", "owner@b-"+randHex(3)+".test")
	hostID := domain.NewID()
	now := e.clk.Now()
	err := appDB.WithTenant(ctx, a.ID, func(ctx context.Context, tx ports.TenantTx) error {
		if err := tx.CreateHost(ctx, domain.Host{ID: hostID, Hostname: "PC-A", CertSerial: "01", CertNotAfter: now.Add(time.Hour), EnrolledAt: now}); err != nil {
			return err
		}
		return tx.CreateAlert(ctx, domain.Alert{ID: domain.NewID(), TS: now, HostID: hostID, Kind: domain.AlertTamper, Message: "x"})
	})
	if err != nil {
		t.Fatal(err)
	}

	// Lectura: desde B, ninguna tabla devuelve filas de A.
	for _, tt := range tenantTables(t) {
		col := "tenant_id"
		if tt.name == "tenants" {
			col = "id"
		}
		var n int
		err := appDB.WithTenantTx(ctx, b.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT count(*) FROM "+pgx.Identifier{tt.name}.Sanitize()+" WHERE "+col+" = $1", a.ID).Scan(&n)
		})
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
		} else if n != 0 {
			t.Errorf("%s: el tenant B ve %d filas del tenant A", tt.name, n)
		}
	}
	// Sin tenant fijado no se ve nada.
	var n int
	if err := appDB.Pool().QueryRow(ctx, "SELECT count(*) FROM hosts").Scan(&n); err != nil || n != 0 {
		t.Fatalf("sin app.tenant_id: %d filas (%v)", n, err)
	}
	// Escritura: UPDATE y DELETE no tocan filas de A; INSERT con tenant ajeno falla.
	err = appDB.WithTenantTx(ctx, b.ID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "UPDATE hosts SET hostname = 'pwned' WHERE id = $1", hostID)
		if err != nil || tag.RowsAffected() != 0 {
			t.Errorf("UPDATE cruzado: %v filas, %v", tag.RowsAffected(), err)
		}
		tag, err = tx.Exec(ctx, "DELETE FROM alerts WHERE tenant_id = $1", a.ID)
		if err != nil || tag.RowsAffected() != 0 {
			t.Errorf("DELETE cruzado: %v filas, %v", tag.RowsAffected(), err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = appDB.WithTenantTx(ctx, b.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO alerts (id, tenant_id, kind, message) VALUES ($1, $2, 'tamper', 'x')", domain.NewID(), a.ID)
		return err
	})
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatalf("INSERT con tenant ajeno debería violar RLS (42501), fue: %v", err)
	}
	err = appDB.WithTenantTx(ctx, b.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE alerts SET tenant_id = $1", a.ID)
		return err
	})
	if err != nil && (!errors.As(err, &pg) || pg.Code != "42501") {
		t.Fatalf("mover filas a otro tenant: %v", err)
	}
	// Por la capa de servicios: un usuario de B no encuentra el host de A.
	actorB := app.Actor{TenantID: b.ID, Role: domain.RoleOwner}
	if _, err := e.svc.GetHost(ctx, actorB, hostID); !domain.IsNotFound(err) {
		t.Fatalf("GetHost cruzado: %v", err)
	}
	hs, err := e.svc.ListHosts(ctx, actorB)
	if err != nil || len(hs) != 0 {
		t.Fatalf("ListHosts de B: %d %v", len(hs), err)
	}
	if err := appDB.WithTenantTx(ctx, "no-uuid", func(pgx.Tx) error { return nil }); err == nil {
		t.Fatal("tenant_id inválido aceptado")
	}
}

func TestAuditLogAppendOnly(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := newTenant(t, e.svc, "Tenant audit", "owner@audit-"+randHex(3)+".test")
	for _, stmt := range []string{"UPDATE audit_log SET action = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log"} {
		err := appDB.WithTenantTx(ctx, a.ID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, stmt)
			return err
		})
		if err == nil {
			t.Errorf("shield_app pudo ejecutar %q", stmt)
		}
	}
	c := ownerConn(t)
	for _, stmt := range []string{"UPDATE audit_log SET action = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log"} {
		if _, err := c.Exec(ctx, stmt); err == nil {
			t.Errorf("el dueño pudo ejecutar %q: el trigger tiene que impedirlo", stmt)
		}
	}
	av, err := e.svc.ListAudit(ctx, app.Actor{TenantID: a.ID, Role: domain.RoleOwner}, 100)
	if err != nil || !av.ChainOK || len(av.Entries) == 0 {
		t.Fatalf("cadena de auditoría: ok=%v n=%d %v", av.ChainOK, len(av.Entries), err)
	}
}
