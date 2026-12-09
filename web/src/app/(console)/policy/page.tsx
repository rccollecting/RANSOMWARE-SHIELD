"use client";

import type { Policy, PolicyInfo } from "@shield/contracts";
import { useState, type FormEvent } from "react";
import { ModeTag } from "@/components/Badges";
import { ErrorMessage, PageHeader, PollStatus } from "@/components/States";
import { isCancelled, useTotp } from "@/components/TotpProvider";
import { ApiError, api, toApiError } from "@/lib/api";
import { canaryLocationLabel, formatDateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

function Summary({ info }: { info: PolicyInfo }) {
  const p = info.body;
  const pct = info.hosts_total > 0 ? Math.round((info.hosts_applied / info.hosts_total) * 100) : 0;
  return (
    <div className="grid-2">
      <section className="card">
        <h2>Versión vigente</h2>
        <dl className="kv">
          <div>
            <dt>Versión</dt>
            <dd>
              v{info.version} <span className="muted small">(seq {info.seq})</span>
            </dd>
          </div>
          <div>
            <dt>Publicada</dt>
            <dd>
              {formatDateTime(info.created_at)}
              {info.created_by ? ` por ${info.created_by}` : ""}
            </dd>
          </div>
          {p.change?.summary && (
            <div>
              <dt>Cambio</dt>
              <dd>{p.change.summary}</dd>
            </div>
          )}
          <div>
            <dt>Aplicación</dt>
            <dd>
              {info.hosts_applied} de {info.hosts_total} hosts ({pct} %)
              <span
                className="progress-bar"
                role="progressbar"
                aria-label="Hosts con la versión vigente"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={pct}
              >
                <span style={{ width: `${pct}%` }} />
              </span>
            </dd>
          </div>
        </dl>
        {info.reductions && info.reductions.length > 0 && (
          <div className="alert alert-warning">
            <strong>Esta versión reduce protección:</strong>
            <ul>
              {info.reductions.map((r, i) => (
                <li key={`${r.rule}-${i}`}>
                  {r.detail} <span className="muted">({r.rule})</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>
      <section className="card">
        <h2>Parámetros principales</h2>
        <dl className="kv">
          <div>
            <dt>Modo</dt>
            <dd>
              <ModeTag mode={p.mode} />
            </dd>
          </div>
          <div>
            <dt>Respuesta automática</dt>
            <dd>{p.response.auto_enabled ? "Activada" : "Apagada"}</dd>
          </div>
          <div>
            <dt>Umbrales</dt>
            <dd>
              Alto ≥ {p.thresholds.high}, Crítico ≥ {p.thresholds.critical}
            </dd>
          </div>
          <div>
            <dt>Decaimiento</dt>
            <dd>
              vida media {p.decay.half_life_seconds} s, ventana {p.decay.window_seconds} s
            </dd>
          </div>
          <div>
            <dt>Canarios</dt>
            <dd>
              {p.canaries.enabled ? "Activos" : "Apagados"}: {p.canaries.locations.map(canaryLocationLabel).join(", ") || "—"}
              {` (rotan cada ${p.canaries.rotate_days} días)`}
            </dd>
          </div>
          <div>
            <dt>Allowlist</dt>
            <dd>{p.allowlist.length} entradas</dd>
          </div>
          <div>
            <dt>Hosts protegidos</dt>
            <dd>{p.host_overrides.protected.length}</dd>
          </div>
          <div>
            <dt>Heartbeat</dt>
            <dd>cada {p.heartbeat_seconds} s</dd>
          </div>
        </dl>
      </section>
    </div>
  );
}

function parsePolicy(text: string): Policy {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    const detail = e instanceof Error ? e.message : "";
    throw new ApiError(0, "validation", `El JSON no es válido. ${detail}`.trim());
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ApiError(0, "validation", "La política tiene que ser un objeto JSON.");
  }
  // El server valida el resto (forma, policyguard y las reglas de E1).
  return parsed as Policy;
}

function Editor({ info, onSaved }: { info: PolicyInfo; onSaved: () => Promise<void> }) {
  const runWithTotp = useTotp();
  const [text, setText] = useState(() => JSON.stringify(info.body, null, 2));
  const [error, setError] = useState<ApiError | null>(null);
  const [saved, setSaved] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSaved(null);
    let body: Policy;
    try {
      body = parsePolicy(text);
    } catch (err) {
      setError(toApiError(err));
      return;
    }
    setBusy(true);
    try {
      const res = await runWithTotp(
        { title: "Publicar una versión nueva de la política", description: `Reemplaza la v${info.version}.` },
        (code) => api.putPolicy(body, code),
      );
      setSaved(res.version);
      setText(JSON.stringify(res.body, null, 2));
      await onSaved();
    } catch (err) {
      if (!isCancelled(err)) setError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card">
      <h2>Editar (JSON)</h2>
      <div className="alert alert-info">
        <strong>Entrega 1: solo sombra.</strong> El servidor rechaza <code>mode: &quot;enforce&quot;</code> y{" "}
        <code>response.auto_enabled: true</code>. Antes de firmar valida los límites del agente (policyguard) y
        muestra acá cualquier violación.
      </div>
      <form className="form" onSubmit={submit}>
        <label className="sr-only" htmlFor="policy-json">
          Política en JSON
        </label>
        <textarea
          id="policy-json"
          className="code-editor"
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={24}
          spellCheck={false}
        />
        <ErrorMessage error={error} />
        {saved !== null && (
          <div className="alert alert-ok" role="status">
            Se publicó la versión v{saved}.
          </div>
        )}
        <div className="form-buttons">
          <button type="button" className="btn" onClick={() => setText(JSON.stringify(info.body, null, 2))}>
            Descartar cambios
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            Publicar versión nueva
          </button>
        </div>
      </form>
    </section>
  );
}

export default function PolicyPage() {
  const poll = usePolling("policy", () => api.policy(), 15000);
  const canEdit = useCan("edit_policy");
  const [editing, setEditing] = useState(false);
  const info = poll.data;

  return (
    <>
      <PageHeader
        title="Política"
        description="Qué detecta el agente y cómo responde. Cada cambio publica una versión firmada que los agentes aplican en el próximo heartbeat."
        actions={
          canEdit && info ? (
            <button type="button" className={editing ? "btn" : "btn btn-primary"} onClick={() => setEditing((v) => !v)}>
              {editing ? "Cerrar el editor" : "Editar"}
            </button>
          ) : undefined
        }
      >
        {info && <span className="tag">v{info.version}</span>}
      </PageHeader>
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!info}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      {info && (
        <>
          <Summary info={info} />
          {canEdit && editing && <Editor info={info} onSaved={poll.refresh} />}
          <details className="card">
            <summary>Ver la política completa (JSON)</summary>
            <pre className="code">{JSON.stringify(info.body, null, 2)}</pre>
          </details>
        </>
      )}
    </>
  );
}
