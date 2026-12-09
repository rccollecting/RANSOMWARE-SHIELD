import type { IncidentStatus, Level, Mode } from "@shield/contracts";
import { LEVEL_LABEL, MODE_LABEL, STATUS_LABEL, formatDateTime, formatDayTime, formatRelative } from "@/lib/format";

/** Nivel de riesgo con color y texto (nunca solo color). */
export function LevelBadge({ level }: { level: Level }) {
  const label = LEVEL_LABEL[level] ?? level;
  return (
    <span className={`badge level level-${level}`} data-level={level}>
      {label}
    </span>
  );
}

export function StatusBadge({ status }: { status: IncidentStatus }) {
  return <span className={`badge status status-${status}`}>{STATUS_LABEL[status] ?? status}</span>;
}

export function ModeTag({ mode }: { mode: Mode }) {
  return <span className={`tag mode-${mode}`}>{MODE_LABEL[mode] ?? mode}</span>;
}

export function ProtectedTag({ value }: { value: boolean }) {
  return value ? <span className="tag tag-protected">Protegido</span> : <span className="muted">No</span>;
}

/**
 * "En línea" o "Sin contacto" con la hora del último heartbeat (día y hora;
 * al pasar el mouse, la fecha completa y hace cuánto).
 */
export function ConnectionStatus({ online, lastSeen }: { online: boolean; lastSeen?: string | null }) {
  if (online) {
    return (
      <span className="conn conn-online">
        <span className="dot" aria-hidden="true" /> En línea
      </span>
    );
  }
  return (
    <span className="conn conn-offline">
      <span className="dot" aria-hidden="true" /> Sin contacto
      <span className="conn-last">
        {lastSeen ? (
          <>
            último heartbeat{" "}
            <time dateTime={lastSeen} title={`${formatDateTime(lastSeen)} (${formatRelative(lastSeen)})`}>
              {formatDayTime(lastSeen)}
            </time>
          </>
        ) : (
          "nunca envió heartbeat"
        )}
      </span>
    </span>
  );
}

export function ScoreValue({ score }: { score: number }) {
  return <span className="score">{score}</span>;
}
