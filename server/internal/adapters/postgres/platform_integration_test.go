//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/testutil"
)

func TestPlatformAdminHasNoTenantAndSeesNoTenantData(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	st := &postgres.AuthStore{DB: appdb}
	a, b := newTenant(t, owner, "a"), newTenant(t, owner, "b")
	for _, tbl := range tenantTables(t, owner) {
		for _, f := range []tenantFixture{a, b} {
			if _, err := owner.ExecContext(ctx, seedSQL[tbl](f.id, f.host, f.incident)); err != nil {
				t.Fatalf("seed %s: %v", tbl, err)
			}
		}
	}

	id, err := st.CreatePlatformAdmin(ctx, "Root@P.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	acct, err := st.LookupLogin(ctx, "root@p.test")
	if err != nil || acct.UserID != id || acct.TenantID != "" || acct.Role != domain.RolePlatformAdmin {
		t.Fatalf("platform admin account: %+v err=%v", acct, err)
	}
	if err := st.CreateSession(ctx, acct, []byte("tok-root"), "c", time.Now().Add(time.Hour), true); err != nil {
		t.Fatal(err)
	}
	ses, err := st.LookupSession(ctx, []byte("tok-root"), time.Now())
	if err != nil || ses.TenantID != "" || ses.Role != domain.RolePlatformAdmin || !ses.TOTPPending {
		t.Fatalf("platform admin session: %+v err=%v", ses, err)
	}

	// Through the platform scope (the only path a platform_admin session has),
	// no row of any tenant is visible in any tenant table.
	err = postgres.WithPlatformTx(ctx, appdb, func(tx *postgres.Tx) error {
		for _, tbl := range tenantTables(t, owner) {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM `+tbl+` WHERE tenant_id IS NOT NULL`).Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				t.Errorf("%s: platform scope sees %d tenant rows, want 0", tbl, n)
			}
		}
		var tenants, admins int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM tenants`).Scan(&tenants); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE tenant_id IS NULL`).Scan(&admins); err != nil {
			return err
		}
		if tenants != 2 || admins != 1 {
			t.Errorf("platform scope: %d tenants (want 2), %d platform users (want 1)", tenants, admins)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// A tenant context never sees the platform admin, and an empty tenant is refused.
	err = postgres.WithTenantTx(ctx, appdb, a.id, func(tx *postgres.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE role = 'platform_admin'`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("tenant A sees %d platform admins, want 0", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := postgres.WithTenantTx(ctx, appdb, "", func(*postgres.Tx) error { return nil }); !errors.Is(err, postgres.ErrInvalidTenant) {
		t.Errorf("empty tenant: err = %v, want ErrInvalidTenant", err)
	}
	// Without any context the platform admin is invisible too.
	var none int
	if err := appdb.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE tenant_id IS NULL`).Scan(&none); err != nil || none != 0 {
		t.Errorf("platform users without context: %d (err %v), want 0", none, err)
	}
}

func TestPlatformAdminRoleAndNullTenantAreTiedByACheckConstraint(t *testing.T) {
	owner, _ := testutil.MigratedDB(t)
	ctx := context.Background()
	a := newTenant(t, owner, "a")
	for name, q := range map[string]string{
		"platform_admin with a tenant": `INSERT INTO users (tenant_id, email, password_hash, role) VALUES ('` + a.id + `', 'p1@x.test', 'h', 'platform_admin')`,
		"owner without a tenant":       `INSERT INTO users (tenant_id, email, password_hash, role) VALUES (NULL, 'p2@x.test', 'h', 'owner')`,
	} {
		if _, err := owner.ExecContext(ctx, q); err == nil {
			t.Errorf("%s must violate users_platform_admin_no_tenant", name)
		}
	}
	if _, err := owner.ExecContext(ctx, `INSERT INTO users (tenant_id, email, password_hash, role) VALUES (NULL, 'p3@x.test', 'h', 'platform_admin')`); err != nil {
		t.Errorf("platform_admin without tenant must be accepted: %v", err)
	}
}

func TestOwnerChangedEventsAndPlatformTOTPReset(t *testing.T) {
	_, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	st := &postgres.AuthStore{DB: appdb}
	tid, p := ownerOf(t, st, "a", "owner@a.test")
	viewer, err := st.CreateUser(ctx, p, "viewer@a.test", "h", domain.RoleViewer, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := st.CreateUser(ctx, p, "owner2@a.test", "h", domain.RoleOwner, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserEmail(ctx, p, second, "New2@A.test", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserEmail(ctx, p, viewer, "v2@a.test", ""); err != nil { // not an owner: no event
		t.Fatal(err)
	}
	if err := st.SetUserDisabled(ctx, p, viewer, true, ""); err != nil { // not an owner: no event
		t.Fatal(err)
	}
	if err := st.SetUserDisabled(ctx, p, second, true, ""); err != nil {
		t.Fatal(err)
	}

	var changes []string
	err = postgres.WithTenantTx(ctx, appdb, tid, func(tx *postgres.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT payload->>'change' || ':' || coalesce(payload->>'old_email', payload->>'email') || ':' || coalesce(payload->>'new_email', '')
FROM audit_log WHERE action = 'owner_changed' ORDER BY seq`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			changes = append(changes, s)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"created:owner@a.test:", "created:owner2@a.test:",
		"email_changed:owner2@a.test:new2@a.test", "disabled:new2@a.test:",
	}
	if len(changes) != len(want) {
		t.Fatalf("owner_changed events = %v, want %v", changes, want)
	}
	for i := range want {
		if changes[i] != want[i] {
			t.Errorf("event %d = %q, want %q", i, changes[i], want[i])
		}
	}

	// Platform recovery for a lost authenticator: leaves TOTP cleared and two audit traces.
	if err := st.BeginTOTPEnrollment(ctx, p, []byte("pending")); err != nil {
		t.Fatal(err)
	}
	if err := st.CompleteTOTPEnrollment(ctx, domain.Principal{UserID: p.UserID, TenantID: tid, Role: domain.RoleOwner, SessionID: "00000000-0000-0000-0000-000000000000"}, 5, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.ResetTOTPByPlatform(ctx, "owner@a.test"); err != nil {
		t.Fatal(err)
	}
	acct, err := st.LookupLogin(ctx, "owner@a.test")
	if err != nil || len(acct.TOTPSecretEnc) != 0 {
		t.Errorf("after platform reset: secret len %d err %v, want cleared", len(acct.TOTPSecretEnc), err)
	}
	var platformTraces int
	err = postgres.WithPlatformTx(ctx, appdb, func(tx *postgres.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id IS NULL AND action = 'platform.totp_reset'`).Scan(&platformTraces)
	})
	if err != nil || platformTraces != 1 {
		t.Errorf("platform trace = %d (err %v), want 1", platformTraces, err)
	}
}
