'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useMemo, useSyncExternalStore, type ReactNode } from 'react';
import { csrfParams, getApi } from '@/lib/api';
import { clearSession, parseSession, sessionSnapshot, subscribeSession, type Role } from '@/lib/session';

const ROLE_LABELS: Record<Role, string> = {
  viewer: 'lector',
  analyst: 'analista',
  approver: 'aprobador',
  owner: 'propietario',
  platform_admin: 'administrador de plataforma',
};

/** Layout, navigation and the session gate: nothing private renders without a full session. */
export function AppShell({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  // undefined on the server and during hydration; the stored value (or null) afterwards.
  const raw = useSyncExternalStore(subscribeSession, sessionSnapshot, () => undefined);
  const ready = raw !== undefined;
  const session = useMemo(() => parseSession(raw ?? null), [raw]);
  const isLogin = pathname === '/login';

  useEffect(() => {
    if (!ready || isLogin) return;
    if (!session) router.replace('/login');
    else if (session.totpEnrollmentRequired && pathname !== '/enroll-totp') router.replace('/enroll-totp');
  }, [ready, isLogin, session, pathname, router]);

  async function logout() {
    try {
      await getApi().POST('/auth/logout', { params: { header: csrfParams() } });
    } finally {
      clearSession();
      router.replace('/login');
    }
  }

  const allowed = isLogin || (session && (!session.totpEnrollmentRequired || pathname === '/enroll-totp'));
  return (
    <>
      <header>
        <strong>Ransomware Shield</strong>
        {session && !session.totpEnrollmentRequired && (
          <>
            <nav aria-label="Principal">
              <Link href="/">Inicio</Link>
            </nav>
            <span>Rol: {ROLE_LABELS[session.role]}</span>
            <button type="button" onClick={logout}>
              Cerrar sesión
            </button>
          </>
        )}
      </header>
      <main>{ready && allowed ? children : null}</main>
    </>
  );
}
