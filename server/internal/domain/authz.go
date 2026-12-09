// Package domain holds the control-plane business types, free of I/O.
package domain

import (
	"errors"
	"time"
)

// ErrNotFound hides whether a row does not exist or belongs to another tenant.
var ErrNotFound = errors.New("not found")

// ErrAlreadyEnrolled is returned when TOTP is already active for the user.
var ErrAlreadyEnrolled = errors.New("totp already enrolled")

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
	ActionEnrollHosts       Action = "enroll_hosts"
)

// AllActions lists every action (tests walk it to cover the whole matrix).
var AllActions = []Action{
	ActionView, ActionComment, ActionMarkFalsePositive, ActionApprove,
	ActionMarkProtected, ActionManageUsers, ActionManageTenants, ActionEnrollHosts,
}

var allowed = map[Role]map[Action]bool{
	RoleViewer:   {ActionView: true},
	RoleAnalyst:  {ActionView: true, ActionComment: true, ActionMarkFalsePositive: true, ActionEnrollHosts: true},
	RoleApprover: {ActionView: true, ActionComment: true, ActionMarkFalsePositive: true, ActionApprove: true},
	RoleOwner: {
		ActionView: true, ActionComment: true, ActionMarkFalsePositive: true, ActionApprove: true,
		ActionMarkProtected: true, ActionManageUsers: true, ActionEnrollHosts: true,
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
	// TOTPSecretEnc is the sealed secret; empty until the user enrolls.
	TOTPSecretEnc []byte
	TOTPLastStep  int64 // last accepted step: a code works once
	LockedUntil   *time.Time
}

// Principal returns the identity used for state changes on this account.
func (a Account) Principal() Principal {
	return Principal{UserID: a.UserID, TenantID: a.TenantID, Role: a.Role}
}

// Session is a valid (not expired, not revoked, user enabled) session.
type Session struct {
	ID        string
	UserID    string
	TenantID  string // empty for platform_admin
	Email     string
	Role      Role
	CSRFToken string
	ExpiresAt time.Time
	// TOTPPending: password was right but TOTP is not enrolled yet. Such a
	// session can only enroll TOTP, never read data.
	TOTPPending bool
}

// Principal is the authenticated caller of a request.
type Principal struct {
	UserID    string
	TenantID  string // empty for platform_admin
	Role      Role
	SessionID string
}
