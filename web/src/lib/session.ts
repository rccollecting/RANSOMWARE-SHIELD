import type { components } from '@contracts/shield.v1';

export type Role = components['schemas']['Role'];

/**
 * What the console remembers about the session. The session token itself lives only in the
 * HttpOnly cookie; sessionStorage (cleared with the tab, never localStorage) holds the CSRF
 * token the server expects back and the role used for the UI.
 */
export type SessionInfo = { csrfToken: string; role: Role; totpEnrollmentRequired: boolean };

const KEY = 'shield.session';
const listeners = new Set<() => void>();

function notify(): void {
  listeners.forEach((l) => l());
}

/** For useSyncExternalStore: components re-render when the session changes in this tab. */
export function subscribeSession(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function sessionSnapshot(): string | null {
  return window.sessionStorage.getItem(KEY);
}

export function saveSession(s: SessionInfo): void {
  window.sessionStorage.setItem(KEY, JSON.stringify(s));
  notify();
}

export function getSession(): SessionInfo | null {
  return parseSession(sessionSnapshot());
}

export function parseSession(raw: string | null): SessionInfo | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as Partial<SessionInfo>;
    if (typeof v.csrfToken !== 'string' || typeof v.role !== 'string') return null;
    return { csrfToken: v.csrfToken, role: v.role, totpEnrollmentRequired: v.totpEnrollmentRequired === true };
  } catch {
    return null;
  }
}

export function clearSession(): void {
  window.sessionStorage.removeItem(KEY);
  notify();
}
