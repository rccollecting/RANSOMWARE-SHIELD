"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, toApiError, type ApiError } from "@/lib/api";
import { Icon } from "../Icon";
import { QrCode } from "../QrCode";
import { Loading } from "../States";

export function AuthCard({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="auth-page">
      <div className="auth-card">
        <p className="brand-auth">
          <Icon name="shield" size={26} />
          Ransomware Shield
        </p>
        <h1>{title}</h1>
        {children}
      </div>
    </main>
  );
}

function AuthError({ error }: { error: ApiError | null }) {
  if (!error) return null;
  const preauthExpired = error.status === 401 && error.code === "unauthorized";
  return (
    <div className="alert alert-error" role="alert">
      <p>{error.message}</p>
      {error.code === "locked" && (
        <p>La cuenta se bloquea 15 minutos tras 5 intentos fallidos. Otro owner puede desbloquearla antes.</p>
      )}
      {preauthExpired && (
        <p>
          <Link href="/login/">Volver a ingresar la contraseña</Link>
        </p>
      )}
    </div>
  );
}

// ── Paso 1: email y contraseña ──────────────────────────────────────
export function LoginForm({ expired = false }: { expired?: boolean }) {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await api.login({ email: email.trim(), password });
      setPassword("");
      router.push(res.next === "totp_enroll" ? "/login/enroll/" : "/login/totp/");
    } catch (err) {
      setError(toApiError(err));
      setBusy(false);
    }
  }

  return (
    <AuthCard title="Ingresar">
      {expired && (
        <div className="alert alert-info" role="status">
          Tu sesión venció o se cerró. Volvé a ingresar.
        </div>
      )}
      <form className="form" onSubmit={submit}>
        <div className="field">
          <label htmlFor="login-email">Email</label>
          <input
            id="login-email"
            type="email"
            autoComplete="username"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
        </div>
        <div className="field">
          <label htmlFor="login-password">Contraseña</label>
          <input
            id="login-password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
        </div>
        <AuthError error={error} />
        <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
          {busy ? "Ingresando…" : "Continuar"}
        </button>
      </form>
      <p className="muted small">
        Después te pedimos el código de tu app autenticadora (TOTP). Es obligatorio para todos los roles.
      </p>
    </AuthCard>
  );
}

// ── Código TOTP compartido por los pasos 2 ──────────────────────────
function CodeForm({
  onSubmit,
  submitLabel,
}: {
  onSubmit: (code: string) => Promise<void>;
  submitLabel: string;
}) {
  const [code, setCode] = useState("");
  const [error, setError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!/^[0-9]{6}$/.test(code)) {
      setError(toApiError(new Error("Ingresá los 6 dígitos de tu app autenticadora.")));
      return;
    }
    setError(null);
    setBusy(true);
    try {
      await onSubmit(code);
    } catch (err) {
      setError(toApiError(err));
      setCode("");
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={submit} noValidate>
      <div className="field">
        <label htmlFor="totp-code">Código de 6 dígitos</label>
        <input
          id="totp-code"
          className="totp-input"
          inputMode="numeric"
          autoComplete="one-time-code"
          maxLength={6}
          value={code}
          onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
          autoFocus
        />
      </div>
      <AuthError error={error} />
      <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
        {busy ? "Verificando…" : submitLabel}
      </button>
    </form>
  );
}

// ── Paso 2a: TOTP ya enrolado ───────────────────────────────────────
export function TotpStep() {
  const router = useRouter();
  return (
    <AuthCard title="Código de verificación">
      <p>Abrí tu app autenticadora e ingresá el código de Ransomware Shield.</p>
      <CodeForm
        submitLabel="Ingresar"
        onSubmit={async (code) => {
          await api.verifyTotp(code);
          router.replace("/");
        }}
      />
      <p className="small">
        <Link href="/login/">Volver</Link>
      </p>
    </AuthCard>
  );
}

function groupSecret(secret: string): string {
  return secret.replace(/\s+/g, "").replace(/(.{4})/g, "$1 ").trim();
}

// ── Paso 2b: primer ingreso, enrolar TOTP ───────────────────────────
export function EnrollStep() {
  const router = useRouter();
  const [data, setData] = useState<{ secret: string; otpauth_url: string } | null>(null);
  const [error, setError] = useState<ApiError | null>(null);

  useEffect(() => {
    let active = true;
    api
      .enrollStart()
      .then((d) => {
        if (active) setData(d);
      })
      .catch((e: unknown) => {
        if (active) setError(toApiError(e));
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <AuthCard title="Configurá tu código TOTP">
      <p>
        Es tu primer ingreso. Antes de ver cualquier dato tenés que enrolar una app autenticadora (por ejemplo
        Microsoft Authenticator, Google Authenticator o 1Password).
      </p>
      {error && <AuthError error={error} />}
      {!data && !error && <Loading label="Generando el código…" />}
      {data && (
        <>
          <ol className="steps">
            <li>Escaneá el código QR con la app.</li>
            <li>Si no podés escanearlo, cargá la clave a mano.</li>
            <li>Ingresá el código de 6 dígitos que muestra la app.</li>
          </ol>
          <div className="enroll-qr">
            <QrCode value={data.otpauth_url} label="Código QR para la app autenticadora" />
          </div>
          <p className="small">
            Clave para cargar a mano: <code className="secret">{groupSecret(data.secret)}</code>
          </p>
          <p className="muted small">No compartas esta clave. No se vuelve a mostrar.</p>
          <CodeForm
            submitLabel="Activar y entrar"
            onSubmit={async (code) => {
              await api.enrollConfirm(code);
              setData(null);
              router.replace("/");
            }}
          />
        </>
      )}
    </AuthCard>
  );
}
