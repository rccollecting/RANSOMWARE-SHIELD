"use client";

import type { EnrollmentToken } from "@shield/contracts";
import { useState, type FormEvent } from "react";
import { Icon } from "@/components/Icon";
import { Empty, ErrorMessage, NoPermission, PageHeader, PollStatus } from "@/components/States";
import { isCancelled, useTotp } from "@/components/TotpProvider";
import { api, toApiError, type ApiError, type CreatedTokens } from "@/lib/api";
import { downloadText, timestampForFile } from "@/lib/download";
import { formatDateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

const MAX_TTL_HOURS = 72;
const MAX_COUNT = 500;

function tokenState(t: EnrollmentToken, now: number): { label: string; className: string } {
  if (t.used_at) return { label: "Usado", className: "tag" };
  if (new Date(t.expires_at).getTime() <= now) return { label: "Vencido", className: "tag tag-warn" };
  return { label: "Vigente", className: "tag tag-ok" };
}

function CreatedPanel({ created, onClose }: { created: CreatedTokens; onClose: () => void }) {
  const [downloaded, setDownloaded] = useState(false);
  return (
    <section className="card card-attention" aria-labelledby="created-title">
      <h2 id="created-title">Tokens generados: {created.tokens.length}</h2>
      <div className="alert alert-warning" role="alert">
        <strong>Copialos o descargá el CSV ahora.</strong> Por seguridad no se vuelven a mostrar. Cada token sirve
        para enrolar un solo equipo.
      </div>
      <div className="form-buttons">
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => {
            downloadText(`tokens-enrolamiento-${timestampForFile()}.csv`, created.csv);
            setDownloaded(true);
          }}
        >
          <Icon name="download" size={18} />
          Descargar CSV
        </button>
        <button type="button" className="btn" onClick={onClose}>
          {downloaded ? "Listo, ya los guardé" : "Cerrar sin descargar"}
        </button>
      </div>
      <div className="table-wrap">
        <table className="table table-compact table-responsive">
          <thead>
            <tr>
              <th scope="col">Token</th>
              <th scope="col">Vence</th>
            </tr>
          </thead>
          <tbody>
            {created.tokens.map((t) => (
              <tr key={t.id}>
                <th scope="row" className="mono break">
                  {t.token}
                </th>
                <td data-label="Vence">{formatDateTime(t.expires_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function GenerateForm({ onCreated }: { onCreated: (c: CreatedTokens) => void }) {
  const runWithTotp = useTotp();
  const [count, setCount] = useState("10");
  const [ttl, setTtl] = useState("24");
  const [label, setLabel] = useState("");
  const [error, setError] = useState<ApiError | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const n = Number(count);
    const h = Number(ttl);
    if (!Number.isInteger(n) || n < 1 || n > MAX_COUNT) {
      setLocalError(`La cantidad va de 1 a ${MAX_COUNT}.`);
      return;
    }
    if (!Number.isInteger(h) || h < 1 || h > MAX_TTL_HOURS) {
      setLocalError(`La vigencia va de 1 a ${MAX_TTL_HOURS} horas.`);
      return;
    }
    setLocalError(null);
    setBusy(true);
    try {
      const body = { count: n, ttl_hours: h, ...(label.trim() ? { label: label.trim() } : {}) };
      const created = await runWithTotp(
        { title: `Generar ${n} tokens de enrolamiento`, description: `Vigencia: ${h} h.` },
        (code) => api.createTokens(body, code),
      );
      onCreated(created);
      setLabel("");
    } catch (err) {
      if (!isCancelled(err)) setError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={submit} noValidate>
      <div className="field-row">
        <div className="field">
          <label htmlFor="tk-count">Cantidad</label>
          <input
            id="tk-count"
            type="number"
            min={1}
            max={MAX_COUNT}
            value={count}
            onChange={(e) => setCount(e.target.value)}
          />
        </div>
        <div className="field">
          <label htmlFor="tk-ttl">Vigencia (horas, máximo {MAX_TTL_HOURS})</label>
          <input
            id="tk-ttl"
            type="number"
            min={1}
            max={MAX_TTL_HOURS}
            value={ttl}
            onChange={(e) => setTtl(e.target.value)}
          />
        </div>
        <div className="field field-grow">
          <label htmlFor="tk-label">Etiqueta (opcional)</label>
          <input
            id="tk-label"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Sucursal Centro, lote 1"
          />
        </div>
      </div>
      {localError && (
        <p className="form-error" role="alert">
          {localError}
        </p>
      )}
      <ErrorMessage error={error} />
      <button type="submit" className="btn btn-primary" disabled={busy}>
        Generar tokens
      </button>
    </form>
  );
}

export default function TokensPage() {
  const canManage = useCan("manage_tokens");
  return canManage ? <Tokens /> : <NoPermission />;
}

function Tokens() {
  const poll = usePolling("tokens", () => api.tokens(), 0);
  const [created, setCreated] = useState<CreatedTokens | null>(null);
  const tokens = poll.data?.tokens;
  const now = poll.updatedAt?.getTime() ?? 0;

  return (
    <>
      <PageHeader
        title="Tokens de enrolamiento"
        description={
          <>
            Cada token enrola un solo equipo y vence a las {MAX_TTL_HOURS} h como máximo. Se usan con{" "}
            <code>install-agent.ps1</code>.
          </>
        }
      />
      {created ? (
        <CreatedPanel created={created} onClose={() => setCreated(null)} />
      ) : (
        <section className="card">
          <h2>Generar un lote</h2>
          <GenerateForm
            onCreated={(c) => {
              setCreated(c);
              void poll.refresh();
            }}
          />
        </section>
      )}
      <section className="card card-flush">
        <div className="card-head">
          <h2>Emitidos</h2>
          {tokens && <span className="muted small">{tokens.length} en total</span>}
        </div>
        <PollStatus
          loading={poll.loading}
          error={poll.error}
          stale={poll.stale}
          hasData={!!tokens}
          updatedAt={poll.updatedAt}
          onRetry={() => void poll.refresh()}
        />
        {tokens &&
          (tokens.length === 0 ? (
            <Empty icon="tokens">No se emitieron tokens todavía.</Empty>
          ) : (
            <div className="table-wrap">
              <table className="table table-responsive">
                <thead>
                  <tr>
                    <th scope="col">Etiqueta</th>
                    <th scope="col">Estado</th>
                    <th scope="col">Creado</th>
                    <th scope="col">Vence</th>
                    <th scope="col">Usado</th>
                    <th scope="col">Host</th>
                    <th scope="col">Creado por</th>
                  </tr>
                </thead>
                <tbody>
                  {tokens
                    .slice()
                    .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
                    .map((t) => {
                      const st = tokenState(t, now);
                      return (
                        <tr key={t.id} className={st.label === "Vigente" ? undefined : "row-muted"}>
                          <th scope="row">{t.label || <span className="muted">Sin etiqueta</span>}</th>
                          <td data-label="Estado">
                            <span className={st.className}>{st.label}</span>
                          </td>
                          <td data-label="Creado">{formatDateTime(t.created_at)}</td>
                          <td data-label="Vence">{formatDateTime(t.expires_at)}</td>
                          <td data-label="Usado">{formatDateTime(t.used_at)}</td>
                          <td data-label="Host">{t.used_by_host ?? "—"}</td>
                          <td data-label="Creado por">{t.created_by ?? "—"}</td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          ))}
      </section>
    </>
  );
}
