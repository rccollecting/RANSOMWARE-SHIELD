import type { paths } from '@contracts/shield.v1';
import createClient from 'openapi-fetch';
import { clearSession, getSession } from './session';

/** A 401 here means a wrong credential or code, not an expired session. */
const AUTH_FLOW_PATHS = new Set(['/api/v1/auth/login', '/api/v1/auth/totp/confirm']);

/** Header parameter every state-changing call must carry (see the CsrfToken parameter in the contract). */
export function csrfParams(): { 'X-CSRF-Token': string } {
  return { 'X-CSRF-Token': getSession()?.csrfToken ?? '' };
}

export function createApi(opts: { onExpired: () => void }) {
  const api = createClient<paths>({
    baseUrl: `${window.location.origin}/api/v1`,
    credentials: 'same-origin',
    fetch: (request) => globalThis.fetch(request),
  });
  api.use({
    onResponse({ request, response }) {
      if (response.status !== 401) return;
      if (AUTH_FLOW_PATHS.has(new URL(request.url).pathname)) return;
      clearSession();
      opts.onExpired();
    },
  });
  return api;
}

/** Client used by the pages: an expired session goes back to login with an explanation. */
export function getApi() {
  // Hard navigation on purpose: it drops every piece of in-memory client state.
  // eslint-disable-next-line @next/next/no-location-assign-relative-destination
  return createApi({ onExpired: () => window.location.assign('/login?reason=expired') });
}
