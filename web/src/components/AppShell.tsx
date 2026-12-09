"use client";

import type { Me } from "@shield/contracts";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, toApiError, type ApiError } from "@/lib/api";
import { ROLE_LABEL } from "@/lib/format";
import { navFor } from "@/lib/roles";
import { SessionProvider, type Session } from "@/lib/session";
import { GuardrailBanner } from "./GuardrailBanner";
import { ErrorMessage, Loading } from "./States";
import { TotpProvider } from "./TotpProvider";

function goToLogin(query = "") {
  // Recarga completa a propósito: descarta todo el estado en memoria de la sesión.
  // eslint-disable-next-line @next/next/no-location-assign-relative-destination
  window.location.assign(`/login/${query}`);
}

/** Navegación lateral según el rol. */
export function Nav({ role, pathname }: { role: Me["user"]["role"]; pathname: string }) {
  const items = navFor(role);
  const current = pathname.endsWith("/") ? pathname : `${pathname}/`;
  return (
    <nav className="sidenav" aria-label="Secciones">
      <ul>
        {items.map((item) => {
          const active = item.href === "/" ? current === "/" : current.startsWith(item.href);
          return (
            <li key={item.href}>
              <Link href={item.href} aria-current={active ? "page" : undefined} className={active ? "active" : undefined}>
                {item.label}
              </Link>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

/**
 * Marco de la consola. No muestra ningún dato hasta tener una sesión completa
 * (contraseña + TOTP): si /auth/me responde 401, va a /login.
 */
export function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname() ?? "/";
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

  const { user } = session;
  return (
    <SessionProvider value={session}>
      <TotpProvider>
        <a className="skip-link" href="#contenido">
          Saltar al contenido
        </a>
        <div className="shell">
          <header className="topbar">
            <Link href="/" className="brand">
              Ransomware Shield
            </Link>
            <span className="tenant" title="Tenant">
              {user.tenant_name}
            </span>
            <span className="topbar-spacer" />
            <span className="user">
              {user.email} · <span className="role">{ROLE_LABEL[user.role]}</span>
            </span>
            <button type="button" className="btn btn-small" onClick={() => void logout()}>
              Salir
            </button>
          </header>
          <Nav role={user.role} pathname={pathname} />
          <main id="contenido" className="content">
            <GuardrailBanner />
            {children}
          </main>
        </div>
      </TotpProvider>
    </SessionProvider>
  );
}
