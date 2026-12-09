"use client";

import type { Me } from "@shield/contracts";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api, toApiError, type ApiError } from "@/lib/api";
import { ROLE_LABEL } from "@/lib/format";
import { NAV_GROUP_LABEL, isActive, navFor, type NavGroup, type NavItem } from "@/lib/roles";
import { SessionProvider, type Session } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";
import { GuardrailBanner } from "./GuardrailBanner";
import { Icon } from "./Icon";
import { ErrorMessage, Loading } from "./States";
import { ToastProvider } from "./Toast";
import { TotpProvider } from "./TotpProvider";

function goToLogin(query = "") {
  // Recarga completa a propósito: descarta todo el estado en memoria de la sesión.
  // eslint-disable-next-line @next/next/no-location-assign-relative-destination
  window.location.assign(`/login/${query}`);
}

/** Pendientes que se muestran junto al ítem del menú. */
export interface NavCounts {
  incidents?: number;
  alerts?: number;
}

function countFor(item: NavItem, counts?: NavCounts): number {
  if (item.href === "/incidents/") return counts?.incidents ?? 0;
  if (item.href === "/alerts/") return counts?.alerts ?? 0;
  return 0;
}

/**
 * Contador del menú. aria-label en un span se ignora, así que el texto para el
 * lector va aparte (`part="sr"`), después del nombre de la sección.
 */
function CountBadge({ n, label, part = "both" }: { n: number; label: string; part?: "both" | "visual" | "sr" }) {
  if (n <= 0) return null;
  return (
    <>
      {part !== "sr" && (
        <span className="nav-count" aria-hidden="true">
          {n > 99 ? "99+" : n}
        </span>
      )}
      {part !== "visual" && <span className="sr-only">{` (${n} ${label})`}</span>}
    </>
  );
}

const COUNT_LABEL: Record<string, string> = {
  "/incidents/": "abiertos",
  "/alerts/": "sin reconocer",
};

/** Navegación lateral según el rol, agrupada. */
export function Nav({
  role,
  pathname,
  counts,
  onNavigate,
}: {
  role: Me["user"]["role"];
  pathname: string;
  counts?: NavCounts;
  onNavigate?: () => void;
}) {
  const items = navFor(role);
  const groups = (Object.keys(NAV_GROUP_LABEL) as NavGroup[])
    .map((g) => ({ group: g, items: items.filter((i) => i.group === g) }))
    .filter((g) => g.items.length > 0);
  return (
    <nav className="sidenav" aria-label="Secciones">
      {groups.map(({ group, items: groupItems }) => (
        <div key={group} className="nav-group">
          <p className="nav-group-title" aria-hidden="true">
            {NAV_GROUP_LABEL[group]}
          </p>
          <ul>
            {groupItems.map((item) => {
              const active = isActive(item.href, pathname);
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    aria-current={active ? "page" : undefined}
                    className={active ? "nav-link active" : "nav-link"}
                    onClick={onNavigate}
                  >
                    <Icon name={item.icon} />
                    <span className="nav-label">{item.label}</span>
                    <CountBadge n={countFor(item, counts)} label={COUNT_LABEL[item.href] ?? ""} />
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

/** Barra inferior del celular: las 4 secciones de uso diario y "Más". */
function BottomNav({
  pathname,
  counts,
  menuOpen,
  onMenu,
}: {
  pathname: string;
  counts?: NavCounts;
  menuOpen: boolean;
  onMenu: () => void;
}) {
  const quick: { href: string; label: string; icon: NavItem["icon"] }[] = [
    { href: "/", label: "Inicio", icon: "home" },
    { href: "/hosts/", label: "Hosts", icon: "hosts" },
    { href: "/incidents/", label: "Incidentes", icon: "incidents" },
    { href: "/alerts/", label: "Alertas", icon: "alerts" },
  ];
  return (
    <nav className="bottomnav" aria-label="Accesos rápidos">
      {quick.map((q) => {
        const active = isActive(q.href, pathname);
        const n = q.href === "/incidents/" ? counts?.incidents : q.href === "/alerts/" ? counts?.alerts : 0;
        return (
          <Link
            key={q.href}
            href={q.href}
            className={active ? "bottomnav-item active" : "bottomnav-item"}
            aria-current={active ? "page" : undefined}
          >
            <span className="bottomnav-icon">
              <Icon name={q.icon} size={22} />
              <CountBadge n={n ?? 0} label={COUNT_LABEL[q.href] ?? ""} part="visual" />
            </span>
            <span>{q.label}</span>
            <CountBadge n={n ?? 0} label={COUNT_LABEL[q.href] ?? ""} part="sr" />
          </Link>
        );
      })}
      <button
        type="button"
        className={menuOpen ? "bottomnav-item active" : "bottomnav-item"}
        onClick={onMenu}
        aria-expanded={menuOpen}
        aria-controls="menu-lateral"
      >
        <span className="bottomnav-icon">
          <Icon name="more" size={22} />
        </span>
        <span>Más</span>
      </button>
    </nav>
  );
}

function initials(email: string): string {
  const name = email.split("@")[0] ?? "";
  const parts = name.split(/[._-]+/).filter(Boolean);
  const letters = parts.length > 1 ? parts.slice(0, 2).map((p) => p.charAt(0)).join("") : name.slice(0, 2);
  return letters.toUpperCase();
}

function Shell({ session, children }: { session: Session; children: ReactNode }) {
  const { user } = session;
  const pathname = usePathname() ?? "/";
  // El menú del celular queda abierto solo en la sección donde se abrió: al
  // navegar se cierra solo.
  const [menuPath, setMenuPath] = useState<string | null>(null);
  const menuOpen = menuPath === pathname;
  const closeRef = useRef<HTMLButtonElement>(null);
  const dash = usePolling("nav-counts", () => api.dashboard(), 15000);
  const counts: NavCounts = { incidents: dash.data?.incidents_open, alerts: dash.data?.alerts_open };

  const closeMenu = useCallback(() => setMenuPath(null), []);
  const openMenu = useCallback(() => setMenuPath(pathname), [pathname]);

  useEffect(() => {
    if (!menuOpen) return;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuPath(null);
    };
    document.addEventListener("keydown", onKey);
    document.body.classList.add("no-scroll");
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.classList.remove("no-scroll");
    };
  }, [menuOpen]);

  return (
    <ToastProvider onNotify={() => void dash.refresh()}>
      <a className="skip-link" href="#contenido">
        Saltar al contenido
      </a>
      <div className="shell">
        <header className="mobilebar">
          <button
            type="button"
            className="icon-btn mobilebar-menu"
            aria-label="Abrir el menú"
            aria-expanded={menuOpen}
            aria-controls="menu-lateral"
            onClick={openMenu}
          >
            <Icon name="menu" size={22} />
          </button>
          <Link href="/" className="brand">
            <Icon name="shield" size={22} className="brand-mark" />
            <span>Ransomware Shield</span>
          </Link>
          <Link
            href="/alerts/"
            className="icon-btn mobilebar-alerts"
            aria-label={counts.alerts ? `Alertas (${counts.alerts} sin reconocer)` : "Alertas"}
          >
            <Icon name="alerts" size={22} />
            <CountBadge n={counts.alerts ?? 0} label="sin reconocer" part="visual" />
          </Link>
        </header>

        {menuOpen && <div className="drawer-backdrop" onClick={closeMenu} aria-hidden="true" />}

        <aside id="menu-lateral" className={menuOpen ? "sidebar open" : "sidebar"} aria-label="Menú">
          <div className="sidebar-head">
            <Link href="/" className="brand" onClick={closeMenu}>
              <Icon name="shield" size={26} className="brand-mark" />
              <span>Ransomware Shield</span>
            </Link>
            <button ref={closeRef} type="button" className="icon-btn sidebar-close" aria-label="Cerrar el menú" onClick={closeMenu}>
              <Icon name="close" />
            </button>
          </div>
          <p className="sidebar-tenant" title="Tenant">
            {user.tenant_name}
          </p>
          <Nav role={user.role} pathname={pathname} counts={counts} onNavigate={closeMenu} />
          <div className="sidebar-user">
            <span className="avatar" aria-hidden="true">
              {initials(user.email)}
            </span>
            <span className="sidebar-user-text">
              <span className="sidebar-user-email" title={user.email}>
                {user.email}
              </span>
              <span className="sidebar-user-role">{ROLE_LABEL[user.role]}</span>
            </span>
            <button type="button" className="icon-btn" aria-label="Salir" title="Salir" onClick={() => void session.logout()}>
              <Icon name="logout" />
            </button>
          </div>
        </aside>

        <main id="contenido" className="content">
          <GuardrailBanner />
          {children}
        </main>

        <BottomNav pathname={pathname} counts={counts} menuOpen={menuOpen} onMenu={menuOpen ? closeMenu : openMenu} />
      </div>
    </ToastProvider>
  );
}

/**
 * Marco de la consola. No muestra ningún dato hasta tener una sesión completa
 * (contraseña + TOTP): si /auth/me responde 401, va a /login.
 */
export function AppShell({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let active = true;
    api
      .me()
      .then((m) => {
        if (!active) return;
        if (!m.user.totp_enrolled) {
          goToLogin();
          return;
        }
        setMe(m);
      })
      .catch((e: unknown) => {
        if (!active) return;
        const err = toApiError(e);
        // El 401 ya redirige a /login desde el cliente de API.
        if (err.status !== 401) setError(err);
      });
    return () => {
      active = false;
    };
  }, [attempt]);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Igual se sale: la cookie vence sola.
    }
    goToLogin();
  }, []);

  const session = useMemo<Session | null>(() => (me ? { user: me.user, logout } : null), [me, logout]);

  if (!session) {
    return (
      <div className="boot">
        {error ? (
          <ErrorMessage
            error={error}
            onRetry={() => {
              setError(null);
              setAttempt((n) => n + 1);
            }}
          />
        ) : (
          <Loading label="Verificando la sesión…" />
        )}
      </div>
    );
  }

  return (
    <SessionProvider value={session}>
      <TotpProvider>
        <Shell session={session}>{children}</Shell>
      </TotpProvider>
    </SessionProvider>
  );
}
