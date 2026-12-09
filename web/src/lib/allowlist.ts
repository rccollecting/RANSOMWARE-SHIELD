import type { AllowlistEntry, SignalRecord } from "@shield/contracts";

export type AllowlistKind = AllowlistEntry["kind"];

export interface AllowlistDraft {
  kind: AllowlistKind;
  sha256: string;
  signer: string;
  path_prefix: string;
  reason: string;
  /** Vacío = todos los hosts. */
  host_id: string;
  /** Valor de <input type="datetime-local">; vacío = sin vencimiento. */
  expires_at: string;
}

export const EMPTY_DRAFT: AllowlistDraft = {
  kind: "sha256",
  sha256: "",
  signer: "",
  path_prefix: "",
  reason: "",
  host_id: "",
  expires_at: "",
};

export type DraftErrors = Partial<Record<keyof AllowlistDraft, string>>;

const SHA256_RE = /^[0-9a-f]{64}$/;
const WILDCARD_RE = /[*?]/;

/**
 * Validación local antes de pedir el TOTP. La que manda es la del server
 * (policyguard, 422): acá solo se atajan los errores obvios.
 * Regla del diseño (§4.3, §18.2): SHA-256 exacto, o firmante verificado + ruta.
 * Ruta sola nunca; comodines nunca.
 */
export function validateDraft(d: AllowlistDraft, now: Date = new Date()): DraftErrors {
  const errors: DraftErrors = {};
  if (d.kind === "sha256") {
    if (!SHA256_RE.test(d.sha256.trim().toLowerCase())) {
      errors.sha256 = "El SHA-256 tiene que tener exactamente 64 caracteres hexadecimales.";
    }
  } else {
    const signer = d.signer.trim();
    if (!signer || WILDCARD_RE.test(signer)) {
      errors.signer = "Indicá el firmante verificado (sin comodines).";
    }
    const path = d.path_prefix.trim();
    if (!path) {
      errors.path_prefix = "Con firmante, la ruta es obligatoria.";
    }
  }
  if (d.path_prefix.trim() && WILDCARD_RE.test(d.path_prefix)) {
    errors.path_prefix = "La ruta no puede tener comodines.";
  }
  if (!d.reason.trim()) {
    errors.reason = "Explicá el motivo: queda en la auditoría.";
  } else if (d.reason.length > 500) {
    errors.reason = "El motivo no puede superar los 500 caracteres.";
  }
  if (d.expires_at) {
    const t = new Date(d.expires_at);
    if (Number.isNaN(t.getTime())) errors.expires_at = "Fecha inválida.";
    else if (t.getTime() <= now.getTime()) errors.expires_at = "El vencimiento tiene que ser futuro.";
  }
  return errors;
}

function newId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  return `al-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

/** Arma la entrada del contrato. Solo manda los campos del tipo elegido. */
export function draftToEntry(d: AllowlistDraft, id: string = newId()): AllowlistEntry {
  const entry: AllowlistEntry = { id, kind: d.kind, reason: d.reason.trim() };
  if (d.kind === "sha256") {
    entry.sha256 = d.sha256.trim().toLowerCase();
  } else {
    entry.signer = d.signer.trim();
  }
  const path = d.path_prefix.trim();
  if (path) entry.path_prefix = path;
  if (d.host_id) entry.host_id = d.host_id;
  if (d.expires_at) entry.expires_at = new Date(d.expires_at).toISOString();
  return entry;
}

export interface AllowlistCandidate {
  key: string;
  draft: AllowlistDraft;
  image?: string;
  description: string;
}

/**
 * Candidatos a allowlist desde las señales de un falso positivo: el SHA-256 de
 * la imagen o su firmante + ruta. Deduplicados.
 */
export function candidatesFromSignals(signals: SignalRecord[], reason: string): AllowlistCandidate[] {
  const out = new Map<string, AllowlistCandidate>();
  for (const s of signals) {
    if (s.image_sha256) {
      const sha = s.image_sha256.toLowerCase();
      const key = `sha256:${sha}`;
      if (!out.has(key)) {
        out.set(key, {
          key,
          image: s.image,
          description: `SHA-256 ${sha}`,
          draft: { ...EMPTY_DRAFT, kind: "sha256", sha256: sha, reason },
        });
      }
    }
    const path = s.image || s.path;
    if (s.signer && path) {
      const key = `signer:${s.signer}|${path}`;
      if (!out.has(key)) {
        out.set(key, {
          key,
          image: s.image,
          description: `Firmante «${s.signer}» + ruta ${path}`,
          draft: { ...EMPTY_DRAFT, kind: "signer", signer: s.signer, path_prefix: path, reason },
        });
      }
    }
  }
  return [...out.values()];
}
