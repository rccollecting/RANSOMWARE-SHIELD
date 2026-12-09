// Guardas de rol de la UI. Solo ocultan controles: la API Go es la única que
// decide permisos (design §7) y responde 403 si alguien fuerza la acción.
import type { Role } from "@shield/contracts";

export type Capability =
  | "view"
  | "comment"
  | "classify_incident"
  | "ack_alert"
  | "edit_protected"
  | "manage_allowlist"
  | "edit_policy"
  | "manage_tokens"
  | "manage_users"
  | "view_audit"
  | "manage_tenants";

const RANK: Record<Role, number> = {
  viewer: 0,
  analyst: 1,
  approver: 2,
  owner: 3,
  // En la consola, platform_admin ve lo mismo que un owner y además Tenants.
  platform_admin: 3,
};

const MIN_RANK: Record<Exclude<Capability, "manage_tenants">, number> = {
  view: 0,
  comment: 1,
  classify_incident: 1,
  ack_alert: 1,
  edit_protected: 3,
  manage_allowlist: 3,
  edit_policy: 3,
  manage_tokens: 3,
  manage_users: 3,
  view_audit: 3,
};

export function can(role: Role | null | undefined, cap: Capability): boolean {
  if (!role) return false;
  if (cap === "manage_tenants") return role === "platform_admin";
  return RANK[role] >= MIN_RANK[cap];
}

export interface NavItem {
  href: string;
  label: string;
  cap: Capability;
}

export const NAV_ITEMS: readonly NavItem[] = [
  { href: "/", label: "Inicio", cap: "view" },
  { href: "/hosts/", label: "Hosts", cap: "view" },
  { href: "/incidents/", label: "Incidentes", cap: "view" },
  { href: "/alerts/", label: "Alertas", cap: "view" },
  { href: "/allowlist/", label: "Allowlist", cap: "view" },
  { href: "/policy/", label: "Política", cap: "view" },
  { href: "/tokens/", label: "Tokens de enrolamiento", cap: "manage_tokens" },
  { href: "/users/", label: "Usuarios", cap: "manage_users" },
  { href: "/audit/", label: "Auditoría", cap: "view_audit" },
  { href: "/tenants/", label: "Tenants", cap: "manage_tenants" },
];

export function navFor(role: Role | null | undefined): NavItem[] {
  return NAV_ITEMS.filter((item) => can(role, item.cap));
}

/** Roles que un owner puede asignar dentro de su tenant. */
export const ASSIGNABLE_ROLES: readonly Role[] = ["owner", "approver", "analyst", "viewer"];
