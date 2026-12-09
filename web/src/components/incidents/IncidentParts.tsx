"use client";

import type { Incident, IncidentEvent, IncidentStatus } from "@shield/contracts";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { LevelBadge, StatusBadge } from "../Badges";
import { ActionList } from "../Detections";
import { ErrorMessage } from "../States";
import { type ApiError, type IncidentStatusChange, toApiError } from "@/lib/api";
import { EVENT_KIND_LABEL, formatDateTime, formatRelative } from "@/lib/format";

export function incidentHref(id: string): string {
  return `/incidents/detail/?id=${encodeURIComponent(id)}`;
}

function When({ ts }: { ts: string }) {
  return (
    <time dateTime={ts} title={formatDateTime(ts)}>
      {formatRelative(ts)}
    </time>
  );
}

/** Lista de incidentes: toda la fila abre el detalle; en el celular cada fila es una tarjeta. */
export function IncidentTable({ incidents }: { incidents: Incident[] }) {
  return (
    <div className="table-wrap">
      <table className="table table-responsive table-clickable">
        <thead>
          <tr>
            <th scope="col">Incidente</th>
            <th scope="col">Host</th>
            <th scope="col">Nivel</th>
            <th scope="col" className="num">
              Score máx.
            </th>
            <th scope="col">Estado</th>
            <th scope="col">Abierto</th>
            <th scope="col">Actualizado</th>
          </tr>
        </thead>
        <tbody>
          {incidents.map((i) => (
            <tr key={i.id}>
              <th scope="row">
                <Link href={incidentHref(i.id)} className="row-link">
                  {i.title}
                </Link>{" "}
                {i.shadow && <span className="tag mode-shadow">Sombra</span>}
              </th>
              <td data-label="Host" className="nowrap">
                <Link href={`/hosts/detail/?id=${encodeURIComponent(i.host_id)}`}>{i.hostname}</Link>
              </td>
              <td data-label="Nivel">
                <LevelBadge level={i.level} />
              </td>
              <td className="num" data-label="Score máx.">
                {i.max_score}
              </td>
              <td data-label="Estado">
                <StatusBadge status={i.status} />
              </td>
              <td data-label="Abierto" className="nowrap">
                <When ts={i.opened_at} />
              </td>
              <td data-label="Actualizado" className="nowrap">
                <When ts={i.updated_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Qué hizo (o, en sombra, qué habría hecho) el agente. */
export function IncidentResponse({ incident }: { incident: Pick<Incident, "shadow" | "would_have"> }) {
  return (
    <section className={`card ${incident.shadow ? "card-shadow" : ""}`} aria-labelledby="response-title">
      <h2 id="response-title">{incident.shadow ? "En sombra: lo que habría hecho el agente" : "Respuesta"}</h2>
      {incident.shadow && <p className="muted">Modo sombra: no se ejecutó ninguna acción sobre el equipo.</p>}
      <ActionList actions={incident.would_have} empty="El agente no registró acciones para este incidente." />
    </section>
  );
}

export function IncidentEvents({ events }: { events: IncidentEvent[] }) {
  if (events.length === 0) return <p className="muted">Sin eventos.</p>;
  const sorted = events.slice().sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());
  return (
    <ol className="timeline">
      {sorted.map((e) => (
        <li key={e.id} className={`tl-event tl-${e.kind}`}>
          <time dateTime={e.ts} className="tl-time">
            {formatDateTime(e.ts)}
          </time>
          <div>
            <span className="tag">{EVENT_KIND_LABEL[e.kind] ?? e.kind}</span>{" "}
            {e.actor && <strong>{e.actor}: </strong>}
            <span className={e.kind === "comment" ? "comment-text" : undefined}>{e.message}</span>
          </div>
        </li>
      ))}
    </ol>
  );
}

const CLOSED: IncidentStatus[] = ["resolved", "false_positive"];

/** Resolver, falso positivo o reabrir, con nota (analyst o más). */
export function ClassifyForm({
  status,
  onSubmit,
}: {
  status: IncidentStatus;
  onSubmit: (change: IncidentStatusChange) => Promise<void>;
}) {
  const closed = CLOSED.includes(status);
  const [target, setTarget] = useState<IncidentStatusChange["status"]>(closed ? "open" : "resolved");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const change: IncidentStatusChange = { status: closed ? "open" : target };
      if (note.trim()) change.note = note.trim();
      await onSubmit(change);
      setNote("");
    } catch (err) {
      setError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={submit} aria-label="Cambiar estado">
      {!closed && (
        <fieldset className="radio-row">
          <legend>Nuevo estado</legend>
          <label>
            <input
              type="radio"
              name="status"
              value="resolved"
              checked={target === "resolved"}
              onChange={() => setTarget("resolved")}
            />{" "}
            Resuelto
          </label>
          <label>
            <input
              type="radio"
              name="status"
              value="false_positive"
              checked={target === "false_positive"}
              onChange={() => setTarget("false_positive")}
            />{" "}
            Falso positivo
          </label>
        </fieldset>
      )}
      <div className="field">
        <label htmlFor="classify-note">Nota</label>
        <textarea
          id="classify-note"
          rows={2}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          maxLength={4000}
          placeholder="Qué se revisó y por qué"
        />
      </div>
      <ErrorMessage error={error} />
      <button type="submit" className="btn btn-primary" disabled={busy}>
        {closed ? "Reabrir el incidente" : target === "resolved" ? "Marcar como resuelto" : "Marcar como falso positivo"}
      </button>
    </form>
  );
}

export function CommentForm({ onSubmit }: { onSubmit: (text: string) => Promise<void> }) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!text.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await onSubmit(text.trim());
      setText("");
    } catch (err) {
      setError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="form" onSubmit={submit} aria-label="Agregar comentario">
      <div className="field">
        <label htmlFor="comment-text">Comentario</label>
        <textarea
          id="comment-text"
          rows={3}
          value={text}
          onChange={(e) => setText(e.target.value)}
          maxLength={4000}
        />
        <span className="muted small">{text.length} / 4000</span>
      </div>
      <ErrorMessage error={error} />
      <button type="submit" className="btn" disabled={busy || !text.trim()}>
        Comentar
      </button>
    </form>
  );
}

export function IncidentHeaderInfo({ incident }: { incident: Incident }) {
  return (
    <dl className="kv">
      <div>
        <dt>Host</dt>
        <dd>
          <Link href={`/hosts/detail/?id=${encodeURIComponent(incident.host_id)}`}>{incident.hostname}</Link>
        </dd>
      </div>
      <div>
        <dt>Nivel</dt>
        <dd>
          <LevelBadge level={incident.level} />
        </dd>
      </div>
      <div>
        <dt>Score máximo</dt>
        <dd>{incident.max_score}</dd>
      </div>
      <div>
        <dt>Estado</dt>
        <dd>
          <StatusBadge status={incident.status} />
        </dd>
      </div>
      <div>
        <dt>Abierto</dt>
        <dd>{formatDateTime(incident.opened_at)}</dd>
      </div>
      <div>
        <dt>Actualizado</dt>
        <dd>{formatDateTime(incident.updated_at)}</dd>
      </div>
      {incident.closed_at && (
        <div>
          <dt>Cerrado</dt>
          <dd>{formatDateTime(incident.closed_at)}</dd>
        </div>
      )}
    </dl>
  );
}
