import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { EnrollTotp } from './EnrollTotp';
import { getSession, saveSession } from '@/lib/session';
import { installFakeApi } from '@/test/fake-api';

const { push, router } = vi.hoisted(() => {
  const push = vi.fn();
  return { push, router: { push, replace: push } };
});
vi.mock('next/navigation', () => ({
  useRouter: () => router,
  usePathname: () => '/enroll-totp',
}));

const URI = 'otpauth://totp/Shield:ana%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Shield';

beforeEach(() => {
  push.mockReset();
  saveSession({ csrfToken: 'tok', role: 'viewer', totpEnrollmentRequired: true });
});
afterEach(() => vi.unstubAllGlobals());

describe('EnrollTotp', () => {
  it('renders the QR locally with the manual secret, in Spanish', async () => {
    installFakeApi({
      'POST /auth/totp/enroll': () => ({ status: 200, json: { secret: 'JBSWY3DPEHPK3PXP', uri: URI } }),
    });
    render(<EnrollTotp />);
    expect(await screen.findByRole('img', { name: 'Código QR para tu app autenticadora' })).toBeInTheDocument();
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Configurá la verificación en dos pasos' })).toBeInTheDocument();
    expect(screen.getByLabelText('Código de verificación')).toBeInTheDocument();
  });

  it('confirms the first code, lifts the restriction and goes home', async () => {
    const { calls } = installFakeApi({
      'POST /auth/totp/enroll': () => ({ status: 200, json: { secret: 'JBSWY3DPEHPK3PXP', uri: URI } }),
      'POST /auth/totp/confirm': () => ({ status: 204 }),
    });
    const user = userEvent.setup();
    render(<EnrollTotp />);
    await screen.findByRole('img');
    await user.type(screen.getByLabelText('Código de verificación'), '123456');
    await user.click(screen.getByRole('button', { name: 'Confirmar' }));
    await waitFor(() => expect(push).toHaveBeenCalledWith('/'));
    const confirm = calls.find((c) => c.key === 'POST /auth/totp/confirm');
    expect(confirm?.body).toEqual({ code: '123456' });
    expect(confirm?.headers.get('X-CSRF-Token')).toBe('tok');
    expect(getSession()?.totpEnrollmentRequired).toBe(false);
  });

  it('shows an alert on a wrong code and keeps the user enrolling', async () => {
    installFakeApi({
      'POST /auth/totp/enroll': () => ({ status: 200, json: { secret: 'JBSWY3DPEHPK3PXP', uri: URI } }),
      'POST /auth/totp/confirm': () => ({ status: 401, text: 'invalid code' }),
    });
    const user = userEvent.setup();
    render(<EnrollTotp />);
    await screen.findByRole('img');
    await user.type(screen.getByLabelText('Código de verificación'), '000000');
    await user.click(screen.getByRole('button', { name: 'Confirmar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('El código no es válido. Revisalo e intentá de nuevo.');
    expect(push).not.toHaveBeenCalled();
    expect(getSession()?.totpEnrollmentRequired).toBe(true);
  });
});
