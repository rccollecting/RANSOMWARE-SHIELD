'use client';

import { useRouter } from 'next/navigation';
import { useState, type FormEvent } from 'react';
import { getApi } from '@/lib/api';
import { saveSession } from '@/lib/session';

const MESSAGES = {
  invalid:
    'Correo, contraseña o código incorrectos. Si tu cuenta está bloqueada, pedile a un propietario que la desbloquee o esperá unos minutos.',
  totpRequired: 'Ingresá el código de verificación de tu app autenticadora.',
  locked: 'Tu cuenta está bloqueada temporalmente. Pedile a un propietario que la desbloquee o esperá unos minutos.',
  rateLimited: 'Demasiados intentos. Esperá un minuto y volvé a probar.',
  generic: 'No pudimos iniciar sesión. Probá de nuevo más tarde.',
} as const;

function failureMessage(status: number, error: unknown): string {
  if (status === 401) {
    const code = (error as { error?: string } | undefined)?.error;
    return code === 'totp_required' ? MESSAGES.totpRequired : MESSAGES.invalid;
  }
  if (status === 423) return MESSAGES.locked;
  if (status === 429) return MESSAGES.rateLimited;
  return MESSAGES.generic;
}

export function LoginForm({ reason }: { reason?: string }) {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      const { data, error: err, response } = await getApi().POST('/auth/login', {
        body: {
          email: String(form.get('email')),
          password: String(form.get('password')),
          totp_code: String(form.get('totp_code') ?? ''),
        },
      });
      if (!data) {
        setError(failureMessage(response.status, err));
        return;
      }
      saveSession({ csrfToken: data.csrf_token, role: data.role, totpEnrollmentRequired: data.totp_enrollment_required });
      router.push(data.totp_enrollment_required ? '/enroll-totp' : '/');
    } catch {
      setError(MESSAGES.generic);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={onSubmit} className="card">
      <h1>Iniciar sesión</h1>
      {reason === 'expired' && <p role="status">Tu sesión venció. Iniciá sesión de nuevo.</p>}
      {error && <p role="alert">{error}</p>}
      <label htmlFor="email">Correo electrónico</label>
      <input id="email" name="email" type="email" autoComplete="username" required />
      <label htmlFor="password">Contraseña</label>
      <input id="password" name="password" type="password" autoComplete="current-password" required />
      <label htmlFor="totp_code">Código de verificación</label>
      <input id="totp_code" name="totp_code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} />
      <button type="submit" disabled={busy}>
        Iniciar sesión
      </button>
    </form>
  );
}
