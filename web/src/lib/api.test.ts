import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApi, csrfParams } from './api';
import { clearSession, getSession, saveSession } from './session';
import { installFakeApi } from '@/test/fake-api';

afterEach(() => vi.unstubAllGlobals());

describe('api client', () => {
  it('sends the stored CSRF token on a mutation, with same-origin credentials', async () => {
    saveSession({ csrfToken: 'csrf-1', role: 'owner', totpEnrollmentRequired: false });
    const { calls } = installFakeApi({
      'POST /auth/logout': () => ({ status: 204 }),
      'GET /hosts': () => ({ status: 200, json: [] }),
    });
    const api = createApi({ onExpired: () => {} });
    await api.POST('/auth/logout', { params: { header: csrfParams() } });
    await api.GET('/hosts');
    expect(calls[0].headers.get('X-CSRF-Token')).toBe('csrf-1');
    expect(calls[0].credentials).toBe('same-origin');
    expect(calls[1].headers.get('X-CSRF-Token')).toBeNull();
  });

  it('clears the session and reports expiry on a 401 outside the login flow', async () => {
    saveSession({ csrfToken: 'csrf-1', role: 'viewer', totpEnrollmentRequired: false });
    installFakeApi({ 'GET /hosts': () => ({ status: 401, text: 'unauthorized' }) });
    const onExpired = vi.fn();
    await createApi({ onExpired }).GET('/hosts');
    expect(onExpired).toHaveBeenCalledOnce();
    expect(getSession()).toBeNull();
  });

  it('does not treat a wrong login or TOTP code as an expired session', async () => {
    saveSession({ csrfToken: 'csrf-1', role: 'viewer', totpEnrollmentRequired: true });
    installFakeApi({ 'POST /auth/totp/confirm': () => ({ status: 401, text: 'invalid code' }) });
    const onExpired = vi.fn();
    await createApi({ onExpired }).POST('/auth/totp/confirm', {
      params: { header: csrfParams() },
      body: { code: '000000' },
    });
    expect(onExpired).not.toHaveBeenCalled();
    expect(getSession()).not.toBeNull();
    clearSession();
  });
});

describe('session store', () => {
  it('keeps only the CSRF token and role, never a session token', () => {
    saveSession({ csrfToken: 'c', role: 'analyst', totpEnrollmentRequired: false });
    expect(JSON.parse(window.sessionStorage.getItem('shield.session') ?? '{}')).toEqual({
      csrfToken: 'c',
      role: 'analyst',
      totpEnrollmentRequired: false,
    });
  });
});
