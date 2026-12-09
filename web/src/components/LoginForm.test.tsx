import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LoginForm } from './LoginForm';
import { getSession } from '@/lib/session';
import { installFakeApi, type Reply, type Routes } from '@/test/fake-api';

const { push, router } = vi.hoisted(() => {
  const push = vi.fn();
  return { push, router: { push, replace: push } };
});
vi.mock('next/navigation', () => ({
  useRouter: () => router,
  usePathname: () => '/login',
}));

beforeEach(() => push.mockReset());
afterEach(() => vi.unstubAllGlobals());

function loginRoute(reply: Reply | ((body: unknown) => Reply)): Routes {
  return { 'POST /auth/login': (c) => (typeof reply === 'function' ? reply(c.body) : reply) };
}

async function submit(code = '') {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText('Correo electrónico'), 'ana@example.com');
  await user.type(screen.getByLabelText('Contraseña'), 'correct horse battery');
  if (code) await user.type(screen.getByLabelText('Código de verificación'), code);
  await user.click(screen.getByRole('button', { name: 'Iniciar sesión' }));
}

describe('LoginForm', () => {
  it('shows every visible text in Spanish', () => {
    render(<LoginForm />);
    expect(screen.getByRole('heading', { name: 'Iniciar sesión' })).toBeInTheDocument();
    expect(screen.getByLabelText('Correo electrónico')).toBeInTheDocument();
    expect(screen.getByLabelText('Contraseña')).toHaveAttribute('type', 'password');
    expect(screen.getByLabelText('Código de verificación')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Iniciar sesión' })).toBeInTheDocument();
  });

  it('tells the user the session expired', () => {
    render(<LoginForm reason="expired" />);
    expect(screen.getByRole('status')).toHaveTextContent('Tu sesión venció. Iniciá sesión de nuevo.');
  });

  it('logs in with password and TOTP, keeps only csrf and role, and goes home', async () => {
    const { calls } = installFakeApi(
      loginRoute({ status: 200, json: { csrf_token: 'tok', role: 'owner', totp_enrollment_required: false } }),
    );
    render(<LoginForm />);
    await submit('123456');
    await waitFor(() => expect(push).toHaveBeenCalledWith('/'));
    expect(calls[0].body).toEqual({
      email: 'ana@example.com',
      password: 'correct horse battery',
      totp_code: '123456',
    });
    expect(getSession()).toEqual({ csrfToken: 'tok', role: 'owner', totpEnrollmentRequired: false });
  });

  it('forces TOTP enrollment on a first login', async () => {
    installFakeApi(
      loginRoute({ status: 200, json: { csrf_token: 'tok', role: 'viewer', totp_enrollment_required: true } }),
    );
    render(<LoginForm />);
    await submit();
    await waitFor(() => expect(push).toHaveBeenCalledWith('/enroll-totp'));
    expect(getSession()?.totpEnrollmentRequired).toBe(true);
  });

  it.each([
    [{ status: 401, text: 'invalid credentials' }, 'Correo, contraseña o código incorrectos.'],
    [{ status: 401, json: { error: 'totp_required' } }, 'Ingresá el código de verificación de tu app autenticadora.'],
    [{ status: 423, text: 'locked' }, 'Tu cuenta está bloqueada temporalmente.'],
    [{ status: 429, text: 'too many attempts' }, 'Demasiados intentos. Esperá un minuto y volvé a probar.'],
    [{ status: 500, text: 'internal error' }, 'No pudimos iniciar sesión. Probá de nuevo más tarde.'],
  ] satisfies [Reply, string][])('shows a Spanish alert for %j', async (reply, message) => {
    installFakeApi(loginRoute(reply));
    render(<LoginForm />);
    await submit();
    expect(await screen.findByRole('alert')).toHaveTextContent(message);
    expect(push).not.toHaveBeenCalled();
    expect(getSession()).toBeNull();
  });
});
