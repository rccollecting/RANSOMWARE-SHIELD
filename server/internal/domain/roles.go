package domain

// Role es el rol de un usuario (design §7).
type Role string

const (
	RolePlatformAdmin Role = "platform_admin"
	RoleOwner         Role = "owner"
	RoleApprover      Role = "approver"
	RoleAnalyst       Role = "analyst"
	RoleViewer        Role = "viewer"
)

// Valid informa si r es un rol conocido.
func (r Role) Valid() bool {
	switch r {
	case RolePlatformAdmin, RoleOwner, RoleApprover, RoleAnalyst, RoleViewer:
		return true
	}
	return false
}

// rank ordena los roles de tenant: viewer < analyst < approver < owner.
// platform_admin no participa del orden: tiene permisos propios.
func (r Role) rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleAnalyst:
		return 2
	case RoleApprover:
		return 3
	case RoleOwner:
		return 4
	}
	return 0
}

// Permission es una capacidad que decide la API (la web nunca decide permisos).
type Permission int

const (
	// PermRead: ver hosts, incidentes, alertas, política y allowlist.
	PermRead Permission = iota
	// PermIncidentWrite: cambiar estado, comentar, reconocer alertas.
	PermIncidentWrite
	// PermAllowlistFromFP: pedir allowlist desde un falso positivo (analyst+).
	PermAllowlistFromFP
	// PermPolicyChange: política, allowlist, `protegido` (owner).
	PermPolicyChange
	// PermManageTokens: tokens de enrolamiento (owner).
	PermManageTokens
	// PermManageUsers: usuarios del tenant (owner; platform_admin en su tenant).
	PermManageUsers
	// PermReadAudit: auditoría del tenant (owner; platform_admin en su tenant).
	PermReadAudit
	// PermManageTenants: alta y listado de tenants (platform_admin).
	PermManageTenants
)

// Can decide si el rol r tiene el permiso p (design §7).
func Can(r Role, p Permission) bool {
	if r == RolePlatformAdmin {
		switch p {
		case PermRead, PermManageUsers, PermReadAudit, PermManageTenants:
			return true
		}
		return false
	}
	switch p {
	case PermRead:
		return r.rank() >= RoleViewer.rank()
	case PermIncidentWrite, PermAllowlistFromFP:
		return r.rank() >= RoleAnalyst.rank()
	case PermPolicyChange, PermManageTokens, PermManageUsers, PermReadAudit:
		return r == RoleOwner
	}
	return false
}

// AssignableRole informa si un administrador puede asignar el rol target en
// un tenant. En el tenant de plataforma solo existe platform_admin; en los
// demás, los cuatro roles de tenant.
func AssignableRole(platformTenant bool, target Role) bool {
	if platformTenant {
		return target == RolePlatformAdmin
	}
	switch target {
	case RoleOwner, RoleApprover, RoleAnalyst, RoleViewer:
		return true
	}
	return false
}
