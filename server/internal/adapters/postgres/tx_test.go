package postgres_test

import (
	"context"
	"errors"
	"testing"

	"ransomware-shield/server/internal/adapters/postgres"
)

func TestWithTenantTxRejectsInvalidTenantBeforeTouchingTheDB(t *testing.T) {
	// A nil pool proves validation happens first: any DB use would panic.
	for _, bad := range []string{"", "not-a-uuid", "00000000-0000-0000-0000-00000000000g", "' OR 1=1 --"} {
		called := false
		err := postgres.WithTenantTx(context.Background(), nil, bad, func(*postgres.Tx) error {
			called = true
			return nil
		})
		if !errors.Is(err, postgres.ErrInvalidTenant) {
			t.Errorf("tenant %q: err = %v, want ErrInvalidTenant", bad, err)
		}
		if called {
			t.Errorf("tenant %q: fn must not run", bad)
		}
	}
}

func TestValidTenantID(t *testing.T) {
	if !postgres.ValidTenantID("0b8f6f0e-1c2d-4e3f-8a9b-0123456789ab") {
		t.Error("canonical uuid must be valid")
	}
	if postgres.ValidTenantID("0B8F6F0E-1C2D-4E3F-8A9B-0123456789AB ") {
		t.Error("trailing space must be invalid")
	}
}
