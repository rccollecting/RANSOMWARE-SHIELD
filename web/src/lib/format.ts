import type {
  Action,
  Alert,
  IncidentEvent,
  IncidentStatus,
  Level,
  Mode,
  Role,
  SignalType,
} from "@shield/contracts";

const dateTimeFmt = new Intl.DateTimeFormat("es-AR", { dateStyle: "short", timeStyle: "medium" });
const timeFmt = new Intl.DateTimeFormat("es-AR", { hour: "2-digit", minute: "2-digit" });
const timeSecFmt = new Intl.DateTimeFormat("es-AR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dayTimeFmt = new Intl.DateTimeFormat("es-AR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });

function toDate(v: string | Date | null | undefined): Date | null {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

/** Fecha y hora local en formato es-AR. */
export function formatDateTime(v: string | Date | null | undefined, empty = "—"): string {
  const d = toDate(v);
  return d ? dateTimeFmt.format(d) : empty;
}

export function formatTime(v: string | Date | null | undefined, withSeconds = false): string {
  const d = toDate(v);
  if (!d) return "—";
  return (withSeconds ? timeSecFmt : timeFmt).format(d);
}

export function formatDayTime(v: string | Date | null | undefined): string {
  const d = toDate(v);
  return d ? dayTimeFmt.format(d) : "—";
}

/** "hace 3 min", "hace 2 h"… */
export function formatRelative(v: string | Date | null | undefined, now: Date = new Date()): string {
  const d = toDate(v);
  if (!d) return "nunca";
  const s = Math.round((now.getTime() - d.getTime()) / 1000);
  if (s < 0) return "recién";
  if (s < 60) return `hace ${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `hace ${m} min`;
  const h = Math.floor(m / 60);
  if (h < 48) return `hace ${h} h`;
  return `hace ${Math.floor(h / 24)} días`;
}

export const LEVELS: readonly Level[] = ["none", "medium", "high", "critical"];

export const LEVEL_LABEL: Record<Level, string> = {
  none: "Normal",
  medium: "Medio",
  high: "Alto",
  critical: "Crítico",
};

export const MODE_LABEL: Record<Mode, string> = {
  shadow: "Sombra",
  enforce: "Respuesta",
};

export const STATUS_LABEL: Record<IncidentStatus, string> = {
  open: "Abierto",
  awaiting_approval: "Esperando aprobación",
  contained: "Contenido",
  resolved: "Resuelto",
  false_positive: "Falso positivo",
};

export const ROLE_LABEL: Record<Role, string> = {
  platform_admin: "Admin. de plataforma",
  owner: "Owner",
  approver: "Aprobador",
  analyst: "Analista",
  viewer: "Lectura",
};

export const SIGNAL_LABEL: Record<SignalType, string> = {
  canary_modified: "Canario modificado",
  canary_share_remote: "Canario de share tocado desde la red",
  mass_file_modification: "Modificación masiva de archivos",
  extension_change_burst: "Ráfaga de cambios de extensión",
  ransom_note_created: "Nota de rescate creada",
  shadow_copy_delete_cmd: "Borrado de instantáneas (comando)",
  bcdedit_recovery_disabled: "Recuperación deshabilitada (bcdedit)",
  backup_catalog_delete_cmd: "Borrado del catálogo de backup",
  shadow_copy_count_drop: "Caída de instantáneas",
  backup_service_stopped: "Servicio de backup detenido",
  defender_detection: "Detección de Defender",
  defender_cfa_block: "Bloqueo de acceso controlado (Defender)",
  defender_tamper: "Manipulación de Defender",
  agent_tamper: "Manipulación del agente",
  intel_hash_match: "Hash conocido de ransomware",
};

export function signalLabel(t: string): string {
  return (SIGNAL_LABEL as Record<string, string>)[t] ?? t;
}

export const ALERT_KIND_LABEL: Record<Alert["kind"], string> = {
  policy_rejected_guardrail: "Guardrail: política rechazada",
  policy_rejected_signature: "Firma de política inválida",
  tamper: "Manipulación del agente",
  heartbeat_lost: "Heartbeat perdido",
};

export const EVENT_KIND_LABEL: Record<IncidentEvent["kind"], string> = {
  created: "Creado",
  level_changed: "Cambio de nivel",
  decision: "Decisión",
  status_changed: "Cambio de estado",
  comment: "Comentario",
  heartbeat_lost: "Heartbeat perdido",
};

export const CANARY_LOCATION_LABEL: Record<string, string> = {
  documents: "Documentos",
  desktop: "Escritorio",
  pictures: "Imágenes",
  profile_root: "Raíz del perfil",
  volume_roots: "Raíz de volúmenes",
  share_roots: "Raíz de shares",
};

export function canaryLocationLabel(v: string): string {
  return CANARY_LOCATION_LABEL[v] ?? v;
}

const WOULD_HAVE: Record<Action["kind"], string> = {
  request_approval: "Habría pedido aprobación humana",
  kill_process: "Habría terminado el proceso",
  cut_smb: "Habría cortado el SMB saliente",
  isolate_full: "Habría aislado el equipo",
};

const DID: Record<Action["kind"], string> = {
  request_approval: "Pidió aprobación humana",
  kill_process: "Terminó el proceso",
  cut_smb: "Cortó el SMB saliente",
  isolate_full: "Aisló el equipo",
};

/** Texto de una acción: en sombra, lo que "habría" hecho. */
export function describeAction(a: Action): string {
  const base = (a.would_have ? WOULD_HAVE : DID)[a.kind] ?? a.kind;
  const pid = a.target_pid ? ` (PID ${a.target_pid})` : "";
  // El agente ya antepone "habría hecho:" en sombra; el rótulo lo dice.
  const detail = (a.reason ?? "").replace(/^\s*habr[ií]a hecho:?\s*/i, "").trim();
  const reason = detail ? `: ${detail}` : "";
  return `${base}${pid}${reason}`;
}

export function formatNumber(n: number, digits = 2): string {
  return n.toLocaleString("es-AR", { maximumFractionDigits: digits });
}

export function shortHash(h: string | null | undefined, n = 12): string {
  if (!h) return "—";
  return h.length > n ? `${h.slice(0, n)}…` : h;
}
