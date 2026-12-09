package domain_test

import (
	"testing"

	"ransomware-shield/server/internal/domain"
)

func TestCanMatrix(t *testing.T) {
	cases := []struct {
		role    domain.Role
		allowed []domain.Action
	}{
		{domain.RoleViewer, []domain.Action{domain.ActionView}},
		{domain.RoleAnalyst, []domain.Action{domain.ActionView, domain.ActionComment, domain.ActionMarkFalsePositive, domain.ActionEnrollHosts}},
		{domain.RoleApprover, []domain.Action{domain.ActionView, domain.ActionComment, domain.ActionMarkFalsePositive, domain.ActionApprove}},
		{domain.RoleOwner, []domain.Action{
			domain.ActionView, domain.ActionComment, domain.ActionMarkFalsePositive, domain.ActionApprove,
			domain.ActionMarkProtected, domain.ActionManageUsers, domain.ActionEnrollHosts,
		}},
		{domain.RolePlatformAdmin, []domain.Action{domain.ActionManageTenants}},
	}
	for _, c := range cases {
		allowed := map[domain.Action]bool{}
		for _, a := range c.allowed {
			allowed[a] = true
		}
		for _, a := range domain.AllActions {
			if got := domain.Can(c.role, a); got != allowed[a] {
				t.Errorf("Can(%s, %s) = %v, want %v", c.role, a, got, allowed[a])
			}
		}
	}
}

func TestUnknownRoleCanDoNothing(t *testing.T) {
	for _, a := range domain.AllActions {
		if domain.Can(domain.Role("root"), a) || domain.Can(domain.Role(""), a) {
			t.Errorf("unknown role allowed to %s", a)
		}
	}
}

func TestRoleValid(t *testing.T) {
	for _, r := range []domain.Role{domain.RoleOwner, domain.RoleApprover, domain.RoleAnalyst, domain.RoleViewer, domain.RolePlatformAdmin} {
		if !r.Valid() {
			t.Errorf("%s must be valid", r)
		}
	}
	if domain.Role("admin").Valid() {
		t.Error(`"admin" is not a role anymore`)
	}
}
