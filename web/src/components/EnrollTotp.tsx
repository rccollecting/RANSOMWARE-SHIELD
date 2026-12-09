'use client';

import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { QrCode } from './QrCode';
import { csrfParams, getApi } from '@/lib/api';
import { getSession, saveSession } from '@/lib/session';

type Enrollment = { secret: string; uri: string };

export function EnrollTotp() {
  const router = useRouter();
  const started = useRef(false);
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    // Once per mount: a second enroll call would rotate the pending secret under the QR.
    if (started.current) return;
    started.current = true;
    getApi()
      .POST('/auth/totp/enroll', { params: { header: csrfParams() } })
      .then(({ data }) => {
        if (data) setEnrollment(data);
        else setError('No pudimos iniciar la configuración. Recargá la página e intentá de nuevo.');
      })
      .catch(() => setError('No pudimos iniciar la configuración. Recargá la página e intentá de nuevo.'));
  }, []);

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get('code') ?? '');
    setError(null);
    try {
      const { response } = await getApi().POST('/auth/totp/confirm', {
        params: { header: csrfParams() },
        body: { code },
      });
      if (response.status === 204) {
        const s = getSession();
        if (s) saveSession({ ...s, totpEnrollmentRequired: false });
        router.push('/');
      } else if (response.status === 401) {
        setError('El código no es válido. Revisalo e intentá de nuevo.');
      } else if (response.status === 429) {
        setError('Demasiados intentos. Esperá un minuto y volvé a probar.');
      } else {
        setError('No pudimos confirmar el código. Probá de nuevo más tarde.');
      }
    } catch {
      setError('No pudimos confirmar el código. Probá de nuevo más tarde.');
    }
  }

  return (
    <section className="card">
      <h1>Configurá la verificación en dos pasos</h1>
      <p>Escaneá el código QR con tu app autenticadora y escribí el código de 6 dígitos que muestra.</p>
      {error && <p role="alert">{error}</p>}
      {enrollment && (
        <>
          <QrCode value={enrollment.uri} label="Código QR para tu app autenticadora" />
          <p>
            Si no podés escanear, ingresá esta clave a mano: <code>{enrollment.secret}</code>
          </p>
          <form onSubmit={onSubmit}>
            <label htmlFor="code">Código de verificación</label>
            <input id="code" name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} required />
            <button type="submit">Confirmar</button>
          </form>
        </>
      )}
    </section>
  );
}
