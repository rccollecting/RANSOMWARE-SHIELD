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

export type NavGroup = "monitor" | "protect" | "admin";

export const NAV_GROUP_LABEL: Record<NavGroup, string> = {
  monitor: "Monitoreo",
  protect: "Protección",
  admin: "Administración",
};

export interface NavItem {
  href: string;
  label: string;
  cap: Capability;
  group: NavGroup;
  icon: "home" | "hosts" | "incidents" | "alerts" | "allowlist" | "policy" | "tokens" | "users" | "audit" | "tenants";
}

export const NAV_ITEMS: readonly NavItem[] = [
  { href: "/", label: "Inicio", cap: "view", group: "monitor", icon: "home" },
  { href: "/hosts/", label: "Hosts", cap: "view", group: "monitor", icon: "hosts" },
  { href: "/incidents/", label: "Incidentes", cap: "view", group: "monitor", icon: "incidents" },
  { href: "/alerts/", label: "Alertas", cap: "view", group: "monitor", icon: "alerts" },
  { href: "/allowlist/", label: "Allowlist", cap: "view", group: "protect", icon: "allowlist" },
  { href: "/policy/", label: "Política", cap: "view", group: "protect", icon: "policy" },
  { href: "/tokens/", label: "Tokens de enrolamiento", cap: "manage_tokens", group: "admin", icon: "tokens" },
  { href: "/users/", label: "Usuarios", cap: "manage_users", group: "admin", icon: "users" },
  { href: "/audit/", label: "Auditoría", cap: "view_audit", group: "admin", icon: "audit" },
  { href: "/tenants/", label: "Tenants", cap: "manage_tenants", group: "admin", icon: "tenants" },
];

/** ¿`href` es la sección de `pathname`? Inicio solo coincide consigo mismo. */
export function isActive(href: string, pathname: string): boolean {
  const current = pathname.endsWith("/") ? pathname : `${pathname}/`;
  return href === "/" ? current === "/" : current.startsWith(href);
}

export function navFor(role: Role | null | undefined): NavItem[] {
  return NAV_ITEMS.filter((item) => can(role, item.cap));
}

/** Roles que un owner puede asignar dentro de su tenant. */
export const ASSIGNABLE_ROLES: readonly Role[] = ["owner", "approver", "analyst", "viewer"];
