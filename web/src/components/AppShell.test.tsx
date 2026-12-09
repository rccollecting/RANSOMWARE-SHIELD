import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppShell } from './AppShell';
import { getSession, saveSession } from '@/lib/session';
import { installFakeApi } from '@/test/fake-api';

const { replace, router } = vi.hoisted(() => {
  const replace = vi.fn();
  return { replace, router: { push: replace, replace } };
});
let pathname = '/';
vi.mock('next/navigation', () => ({
  useRouter: () => router,
  usePathname: () => pathname,
}));

beforeEach(() => {
  replace.mockReset();
  pathname = '/';
});
afterEach(() => vi.unstubAllGlobals());

describe('AppShell', () => {
  it('shows Spanish navigation and the role for a signed-in user', async () => {
    saveSession({ csrfToken: 'tok', role: 'owner', totpEnrollmentRequired: false });
    render(
      <AppShell>
        <p>contenido</p>
      </AppShell>,
    );
    expect(await screen.findByRole('navigation', { name: 'Principal' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Inicio' })).toHaveAttribute('href', '/');
    expect(screen.getByRole('button', { name: 'Cerrar sesión' })).toBeInTheDocument();
    expect(screen.getByText('Rol: propietario')).toBeInTheDocument();
    expect(screen.getByText('contenido')).toBeInTheDocument();
  });

  it('sends an anonymous visitor to login and shows nothing private', async () => {
    render(
      <AppShell>
        <p>contenido</p>
      </AppShell>,
    );
    await waitFor(() => expect(replace).toHaveBeenCalledWith('/login'));
    expect(screen.queryByText('contenido')).not.toBeInTheDocument();
  });

  it('forces a user without TOTP to enroll before seeing anything', async () => {
    saveSession({ csrfToken: 'tok', role: 'viewer', totpEnrollmentRequired: true });
    render(
      <AppShell>
        <p>contenido</p>
      </AppShell>,
    );
    await waitFor(() => expect(replace).toHaveBeenCalledWith('/enroll-totp'));
    expect(screen.queryByText('contenido')).not.toBeInTheDocument();
  });

  it('logs out, clears the session and returns to login', async () => {
    saveSession({ csrfToken: 'tok', role: 'analyst', totpEnrollmentRequired: false });
    const { calls } = installFakeApi({ 'POST /auth/logout': () => ({ status: 204 }) });
    render(
      <AppShell>
        <p>contenido</p>
      </AppShell>,
    );
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Cerrar sesión' }));
    await waitFor(() => expect(replace).toHaveBeenCalledWith('/login'));
    expect(calls[0].headers.get('X-CSRF-Token')).toBe('tok');
    expect(getSession()).toBeNull();
  });

  it('renders the login page without redirecting', async () => {
    pathname = '/login';
    render(
      <AppShell>
        <p>formulario</p>
      </AppShell>,
    );
    expect(await screen.findByText('formulario')).toBeInTheDocument();
    expect(replace).not.toHaveBeenCalled();
  });
});
