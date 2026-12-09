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

var t0 = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func TestTenantsTableIsolatesTenantsAndOnlyPlatformCreates(t *testing.T) {
	_, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	st := &postgres.AuthStore{DB: appdb}

	a, err := st.CreateTenant(ctx, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.CreateTenant(ctx, "tenant-b")
	if err != nil {
		t.Fatal(err)
	}

	names := func(tx *postgres.Tx) (out []string) {
		rows, err := tx.QueryContext(ctx, `SELECT name FROM tenants ORDER BY name`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		return out
	}
	var asA, asPlatform []string
	if err := postgres.WithTenantTx(ctx, appdb, a, func(tx *postgres.Tx) error { asA = names(tx); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := postgres.WithPlatformTx(ctx, appdb, func(tx *postgres.Tx) error { asPlatform = names(tx); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(asA) != 1 || asA[0] != "tenant-a" || len(asPlatform) != 2 {
		t.Errorf("tenant A sees %v, platform sees %v", asA, asPlatform)
	}
	var noCtx int
	if err := appdb.QueryRowContext(ctx, `SELECT count(*) FROM tenants`).Scan(&noCtx); err != nil || noCtx != 0 {
		t.Errorf("tenants without context: %d (err %v), want 0", noCtx, err)
	}
	err = postgres.WithTenantTx(ctx, appdb, b, func(tx *postgres.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO tenants (name) VALUES ('rogue')`)
		return err
	})
	if err == nil {
		t.Error("a tenant context must not create tenants")
	}
	// Creating a tenant is audited on the platform chain.
	var res postgres.ChainResult
	err = postgres.WithPlatformTx(ctx, appdb, func(tx *postgres.Tx) error {
		var err error
		res, err = postgres.Auditor{}.VerifyChain(ctx, tx, "")
		return err
	})
	if err != nil || !res.OK || res.Entries != 2 {
		t.Errorf("platform chain: %+v err=%v, want OK with 2 entries", res, err)
	}
}

// ownerOf creates a tenant and an enabled owner user, returning ids.
func ownerOf(t *testing.T, st *postgres.AuthStore, name, email string) (tenant string, p domain.Principal) {
	t.Helper()
	ctx := context.Background()
	tenant, err := st.CreateTenant(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.BootstrapOwner(ctx, tenant, email, "hash-"+email)
	if err != nil {
		t.Fatal(err)
	}
	return tenant, domain.Principal{UserID: id, TenantID: tenant, Role: domain.RoleOwner}
}

func TestLoginLookupWorksWithoutTenantContextAndNormalizesEmail(t *testing.T) {
	_, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	st := &postgres.AuthStore{DB: appdb}
	_, pa := ownerOf(t, st, "a", "Owner@A.test")
	tb, pb := ownerOf(t, st, "b", "owner@b.test")

	got, err := st.LookupLogin(ctx, " owner@a.TEST ")
	if err != nil || got.UserID != pa.UserID || got.Role != domain.RoleOwner || got.PasswordHash != "hash-Owner@A.test" {
		t.Errorf("lookup a: %+v err=%v", got, err)
	}
	got, err = st.LookupLogin(ctx, "owner@b.test")
	if err != nil || got.TenantID != tb || got.UserID != pb.UserID {
		t.Errorf("lookup b: %+v err=%v", got, err)
	}
	if _, err := st.LookupLogin(ctx, "nobody@x.test"); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown email: err = %v, want ErrNotFound", err)
	}
}

func TestSessionLifecycleExpiryRevocationAndDeactivation(t *testing.T) {
	_, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	st := &postgres.AuthStore{DB: appdb}
	_, pa := ownerOf(t, st, "a", "owner@a.test")
	tb, pb := ownerOf(t, st, "b", "owner@b.test")
	acct := func(p domain.Principal) domain.Account {
		return domain.Account{UserID: p.UserID, TenantID: p.TenantID, Role: p.Role}
	}
	mk := func(p domain.Principal, hash string, exp time.Time) {
		t.Helper()
		if err := st.CreateSession(ctx, acct(p), []byte(hash), "csrf-"+hash, exp, false); err != nil {
			t.Fatal(err)
		}
	}
	live := func(hash string, at time.Time) (domain.Session, error) {
		return st.LookupSession(ctx, []byte(hash), at)
	}

	mk(pa, "tok-a", t0.Add(time.Hour))
	s, err := live("tok-a", t0)
	if err != nil || s.UserID != pa.UserID || s.TenantID != pa.TenantID || s.Role != domain.RoleOwner || s.CSRFToken != "csrf-tok-a" {
		t.Fatalf("live session: %+v err=%v", s, err)
	}
	if _, err := live("tok-a", t0.Add(time.Hour)); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("expired: err = %v, want ErrNotFound", err)
	}
	if _, err := live("other", t0); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("unknown token: err = %v, want ErrNotFound", err)
	}

	// Tenant B cannot revoke A's session (RLS hides it).
	if err := st.RevokeSession(ctx, domain.Principal{UserID: pb.UserID, TenantID: tb, SessionID: s.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := live("tok-a", t0); err != nil {
		t.Errorf("foreign revoke must not affect the session: %v", err)
	}
	if err := st.RevokeSession(ctx, domain.Principal{UserID: pa.UserID, TenantID: pa.TenantID, SessionID: s.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := live("tok-a", t0); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("revoked: err = %v, want ErrNotFound", err)
	}

	// Deactivating the user kills the open session on the next lookup.
	mk(pa, "tok-a2", t0.Add(time.Hour))
	if _, err := live("tok-a2", t0); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserDisabled(ctx, pa, pa.UserID, true, "203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if _, err := live("tok-a2", t0); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("disabled user session: err = %v, want ErrNotFound", err)
	}
	if got, err := st.LookupLogin(ctx, "owner@a.test"); err != nil || !got.Disabled {
		t.Errorf("login lookup of disabled user: %+v err=%v, want Disabled", got, err)
	}
}

func TestCreateUserIsTenantScopedAndAudited(t *testing.T) {
	_, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	st := &postgres.AuthStore{DB: appdb}
	ta, pa := ownerOf(t, st, "a", "owner@a.test")

	id, err := st.CreateUser(ctx, pa, "Viewer@A.test", "h", domain.RoleViewer, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.LookupLogin(ctx, "viewer@a.test")
	if err != nil || got.UserID != id || got.TenantID != ta || got.Role != domain.RoleViewer {
		t.Errorf("created user: %+v err=%v", got, err)
	}
	if _, err := st.CreateUser(ctx, pa, "viewer@a.test", "h", domain.RoleViewer, ""); err == nil {
		t.Error("duplicate email must fail")
	}
	var actions []string
	err = postgres.WithTenantTx(ctx, appdb, ta, func(tx *postgres.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT action FROM audit_log ORDER BY seq`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				return err
			}
			actions = append(actions, a)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(actions) != 3 || actions[0] != "user.create" || actions[1] != "owner_changed" || actions[2] != "user.create" {
		t.Errorf("audit actions = %v, want [user.create owner_changed user.create]", actions)
	}
}
