import type { Action, DecisionRecord, SignalRecord } from "@shield/contracts";
import { LevelBadge, ModeTag } from "./Badges";
import { describeAction, formatDateTime, formatNumber, signalLabel } from "@/lib/format";

/** Acciones de una decisión o incidente: en sombra, "habría ..." */
export function ActionList({ actions, empty = "Sin acciones." }: { actions: Action[]; empty?: string }) {
  if (actions.length === 0) return <p className="muted">{empty}</p>;
  return (
    <ul className="actions">
      {actions.map((a, i) => (
        <li key={`${a.kind}-${i}`} className={a.would_have ? "action-would" : "action-done"}>
          {describeAction(a)}
        </li>
      ))}
    </ul>
  );
}

function DetailMap({ detail }: { detail?: Record<string, string> }) {
  if (!detail) return null;
  const entries = Object.entries(detail);
  if (entries.length === 0) return null;
  return (
    <dl className="kv small">
      {entries.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function SignalItem({ s }: { s: SignalRecord }) {
  return (
    <div className="signal">
      <div className="item-head">
        <strong>{signalLabel(s.type)}</strong>
        {s.allowed && <span className="tag">Permitido por allowlist (p = 0)</span>}
        <span className="muted small">
          sev. {formatNumber(s.severity)} · conf. {formatNumber(s.confidence)} · p {formatNumber(s.p, 3)}
        </span>
      </div>
      <dl className="kv small">
        {s.image && (
          <div>
            <dt>Imagen</dt>
            <dd className="mono">
              {s.image}
              {s.pid ? ` (PID ${s.pid})` : ""}
            </dd>
          </div>
        )}
        {s.image_sha256 && (
          <div>
            <dt>SHA-256</dt>
            <dd className="mono" title={s.image_sha256}>
              {s.image_sha256}
            </dd>
          </div>
        )}
        {s.signer && (
          <div>
            <dt>Firmante</dt>
            <dd>{s.signer}</dd>
          </div>
        )}
        {s.path && (
          <div>
            <dt>Ruta</dt>
            <dd className="mono">{s.path}</dd>
          </div>
        )}
      </dl>
      <DetailMap detail={s.detail} />
    </div>
  );
}

export function DecisionItem({ d }: { d: DecisionRecord }) {
  return (
    <div className="decision">
      <div className="item-head">
        <strong>Decisión</strong> <LevelBadge level={d.prev_level} /> <span aria-label="pasa a">→</span>{" "}
        <LevelBadge level={d.level} />
        <span className="score">score {d.score}</span>
        <ModeTag mode={d.mode} />
        {d.protected && <span className="tag tag-protected">Protegido</span>}
        <span className="muted small">política v{d.policy_version}</span>
      </div>
      {d.attributed_image && (
        <p className="small">
          Proceso atribuido: <span className="mono">{d.attributed_image}</span>
          {d.attributed_pid ? ` (PID ${d.attributed_pid})` : ""}
        </p>
      )}
      {d.contributors.length > 0 && (
        <p className="small">
          Aportes:{" "}
          {d.contributors
            .map((c) => `${signalLabel(c.type)} ${formatNumber(c.p, 2)}${c.n > 1 ? ` (×${c.n})` : ""}`)
            .join(" · ")}
        </p>
      )}
      <ActionList actions={d.actions} empty={d.mode === "shadow" ? "En sombra: sin acciones." : "Sin acciones."} />
    </div>
  );
}

type Entry = { kind: "signal"; ts: string; s: SignalRecord } | { kind: "decision"; ts: string; d: DecisionRecord };

/** Línea de tiempo de señales y decisiones, de la más nueva a la más vieja. */
export function DetectionTimeline({
  signals,
  decisions,
  limit = 200,
}: {
  signals: SignalRecord[];
  decisions: DecisionRecord[];
  limit?: number;
}) {
  const entries: Entry[] = [
    ...signals.map((s): Entry => ({ kind: "signal", ts: s.ts, s })),
    ...decisions.map((d): Entry => ({ kind: "decision", ts: d.ts, d })),
  ].sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());
  if (entries.length === 0) return <p className="state state-empty">Sin señales ni decisiones en el período.</p>;
  const shown = entries.slice(0, limit);
  return (
    <>
      <ol className="timeline">
        {shown.map((e) => (
          <li key={`${e.kind}-${e.kind === "signal" ? e.s.id : e.d.id}`} className={`tl-${e.kind}`}>
            <time dateTime={e.ts} className="tl-time">
              {formatDateTime(e.ts)}
            </time>
            {e.kind === "signal" ? <SignalItem s={e.s} /> : <DecisionItem d={e.d} />}
          </li>
        ))}
      </ol>
      {entries.length > shown.length && (
        <p className="muted small">Se muestran los {shown.length} más recientes de {entries.length}.</p>
      )}
    </>
  );
}
