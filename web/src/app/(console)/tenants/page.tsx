"use client";

import { useState, type FormEvent } from "react";
import { ModeTag } from "@/components/Badges";
import { Empty, ErrorMessage, NoPermission, PageHeader, PollStatus } from "@/components/States";
import { isCancelled, useTotp } from "@/components/TotpProvider";
import { api, toApiError, type ApiError } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

const MIN_PASSWORD = 12;

function CreateTenantForm({ onCreated }: { onCreated: () => Promise<void> }) {
  const runWithTotp = useTotp();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setDone(null);
    const tenantName = name.trim();
    const ownerEmail = email.trim();
    if (!tenantName) return setLocalError("Indicá el nombre del tenant.");
    if (!/^[^\s@]+@[^\s@]+$/.test(ownerEmail)) return setLocalError("Ingresá un email válido para el owner.");
    if (password.length < MIN_PASSWORD)
      return setLocalError(`La contraseña inicial tiene que tener al menos ${MIN_PASSWORD} caracteres.`);
    setLocalError(null);
    setBusy(true);
    try {
      const t = await runWithTotp(
        { title: `Crear el tenant ${tenantName}`, description: `Primer owner: ${ownerEmail}.` },
        (code) => api.createTenant({ name: tenantName, owner_email: ownerEmail, owner_password: password }, code),
      );
      setDone(
        `Se creó el tenant ${t.name}. El owner tiene que enrolar TOTP en su primer ingreso. Para reducir protección en E2 el tenant va a necesitar un segundo usuario approver u owner.`,
      );
      setName("");
      setEmail("");
      setPassword("");
      await onCreated();
    } catch (err) {
      if (!isCancelled(err)) setError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={submit} noValidate aria-label="Alta de tenant">
      <div className="field-row">
        <div className="field field-grow">
          <label htmlFor="nt-name">Nombre del tenant</label>
          <input id="nt-name" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div className="field field-grow">
          <label htmlFor="nt-email">Email del primer owner</label>
          <input id="nt-email" type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
        </div>
        <div className="field field-grow">
          <label htmlFor="nt-pass">Contraseña inicial (mínimo {MIN_PASSWORD})</label>
          <input
            id="nt-pass"
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
      </div>
      {localError && (
        <p className="form-error" role="alert">
          {localError}
        </p>
      )}
      <ErrorMessage error={error} />
      {done && (
        <div className="alert alert-ok" role="status">
          {done}
        </div>
      )}
      <button type="submit" className="btn btn-primary" disabled={busy}>
        Crear tenant
      </button>
    </form>
  );
}

function Tenants() {
  const poll = usePolling("tenants", () => api.tenants(), 0);
  const tenants = poll.data?.tenants;
  return (
    <>
      <PageHeader title="Tenants" description="Solo platform_admin. Cada alta queda auditada." />
      <section className="card">
        <h2>Nuevo tenant</h2>
        <CreateTenantForm onCreated={poll.refresh} />
      </section>
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!tenants}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      {tenants &&
        (tenants.length === 0 ? (
          <Empty>No hay tenants.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table table-responsive">
              <thead>
                <tr>
                  <th scope="col">Nombre</th>
                  <th scope="col">Modo</th>
                  <th scope="col">Respuesta automática</th>
                  <th scope="col">Alta</th>
                </tr>
              </thead>
              <tbody>
                {tenants.map((t) => (
                  <tr key={t.id}>
                    <th scope="row">{t.name}</th>
                    <td data-label="Modo">
                      <ModeTag mode={t.mode} />
                    </td>
                    <td data-label="Respuesta automática">{t.auto_response_enabled ? "Activada" : "Apagada"}</td>
                    <td data-label="Alta">{formatDateTime(t.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
    </>
  );
}

export default function TenantsPage() {
  const canManage = useCan("manage_tenants");
  return canManage ? <Tenants /> : <NoPermission />;
}
