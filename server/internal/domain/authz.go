// Package domain holds the control-plane business types, free of I/O.
package domain

import (
	"errors"
	"time"
)

// ErrNotFound hides whether a row does not exist or belongs to another tenant.
var ErrNotFound = errors.New("not found")

// Role is a user role. platform_admin is outside any tenant's data.
type Role string

// Roles, from least to most privileged inside a tenant.
const (
	RoleViewer        Role = "viewer"
	RoleAnalyst       Role = "analyst"
	RoleApprover      Role = "approver"
	RoleOwner         Role = "owner"
	RolePlatformAdmin Role = "platform_admin"
)

// Valid reports whether r is a known role.
func (r Role) Valid() bool {
	switch r {
	case RoleViewer, RoleAnalyst, RoleApprover, RoleOwner, RolePlatformAdmin:
		return true
	}
	return false
}

// Action is something a user can ask the API to do.
type Action string

// Actions guarded by roles.
const (
	ActionView              Action = "view"
	ActionComment           Action = "comment"
	ActionMarkFalsePositive Action = "mark_false_positive"
	ActionApprove           Action = "approve"
	ActionMarkProtected     Action = "mark_protected"
	ActionManageUsers       Action = "manage_users"
	ActionManageTenants     Action = "manage_tenants"
)

// AllActions lists every action (tests walk it to cover the whole matrix).
var AllActions = []Action{
	ActionView, ActionComment, ActionMarkFalsePositive, ActionApprove,
	ActionMarkProtected, ActionManageUsers, ActionManageTenants,
}

var allowed = map[Role]map[Action]bool{
	RoleViewer:   {ActionView: true},
	RoleAnalyst:  {ActionView: true, ActionComment: true, ActionMarkFalsePositive: true},
	RoleApprover: {ActionView: true, ActionComment: true, ActionMarkFalsePositive: true, ActionApprove: true},
	RoleOwner: {
		ActionView: true, ActionComment: true, ActionMarkFalsePositive: true, ActionApprove: true,
		ActionMarkProtected: true, ActionManageUsers: true,
	},
	RolePlatformAdmin: {ActionManageTenants: true},
}

// Can reports whether the role may perform the action. Unknown roles can do nothing.
func Can(r Role, a Action) bool { return allowed[r][a] }

// Account is what login needs to check a password.
type Account struct {
	UserID       string
	TenantID     string
	PasswordHash string
	Role         Role
	Disabled     bool
}

// Session is a valid (not expired, not revoked, user enabled) session.
type Session struct {
	ID        string
	UserID    string
	TenantID  string
	Role      Role
	CSRFToken string
	ExpiresAt time.Time
}

// Principal is the authenticated caller of a request.
type Principal struct {
	UserID    string
	TenantID  string
	Role      Role
	SessionID string
}
