//go:build integration

package postgres_test

import (
	"context"
	"sort"
	"testing"

	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/testutil"
)

func TestListTenantsReturnsEveryTenantForTheWorker(t *testing.T) {
	owner, appdb := testutil.MigratedDB(t)
	a, b := newTenant(t, owner, "a"), newTenant(t, owner, "b")
	got, err := postgres.ListTenants(context.Background(), appdb)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{a.id, b.id}
	sort.Strings(want)
	sort.Strings(got)
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("tenants = %v, want %v", got, want)
	}
}
