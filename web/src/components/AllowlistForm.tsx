"use client";

import type { AllowlistEntry } from "@shield/contracts";
import { useId, useState, type FormEvent } from "react";
import { type ApiError, toApiError } from "@/lib/api";
import {
  EMPTY_DRAFT,
  draftToEntry,
  validateDraft,
  type AllowlistDraft,
  type DraftErrors,
} from "@/lib/allowlist";
import { isCancelled } from "./TotpProvider";
import { ErrorMessage } from "./States";

export interface HostOption {
  id: string;
  hostname: string;
}

/**
 * Alta de allowlist por SHA-256 o por firmante + ruta. `onSubmit` hace el
 * pedido (con TOTP); si el server responde 422 se muestran las violaciones
 * de policyguard.
 */
export function AllowlistForm({
  initial,
  hosts = [],
  onSubmit,
  onCancel,
  submitLabel = "Agregar a la allowlist",
}: {
  initial?: Partial<AllowlistDraft>;
  hosts?: HostOption[];
  onSubmit: (entry: AllowlistEntry) => Promise<void>;
  onCancel?: () => void;
  submitLabel?: string;
}) {
  const [draft, setDraft] = useState<AllowlistDraft>({ ...EMPTY_DRAFT, ...initial });
  const [errors, setErrors] = useState<DraftErrors>({});
  const [serverError, setServerError] = useState<ApiError | null>(null);
  const [busy, setBusy] = useState(false);
  const uid = useId();

  function set<K extends keyof AllowlistDraft>(key: K, value: AllowlistDraft[K]) {
    setDraft((d) => ({ ...d, [key]: value }));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    const errs = validateDraft(draft);
    setErrors(errs);
    setServerError(null);
    if (Object.keys(errs).length > 0) return;
    setBusy(true);
    try {
      await onSubmit(draftToEntry(draft));
      setDraft({ ...EMPTY_DRAFT, kind: draft.kind });
    } catch (err) {
      if (!isCancelled(err)) setServerError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }

  const fieldId = (k: string) => `${uid}-${k}`;
  const errorFor = (k: keyof AllowlistDraft) =>
    errors[k] ? (
      <span className="field-error" id={`${fieldId(k)}-err`}>
        {errors[k]}
      </span>
    ) : null;

  return (
    <form className="form allowlist-form" onSubmit={submit} noValidate aria-label="Alta de allowlist">
      <fieldset className="radio-row">
        <legend>Identificar el proceso por</legend>
        <label>
          <input
            type="radio"
            name="kind"
            value="sha256"
            checked={draft.kind === "sha256"}
            onChange={() => set("kind", "sha256")}
          />{" "}
          SHA-256 exacto
        </label>
        <label>
          <input
            type="radio"
            name="kind"
            value="signer"
            checked={draft.kind === "signer"}
            onChange={() => set("kind", "signer")}
          />{" "}
          Firmante verificado + ruta
        </label>
      </fieldset>

      {draft.kind === "sha256" ? (
        <div className="field">
          <label htmlFor={fieldId("sha256")}>SHA-256 de la imagen</label>
          <input
            id={fieldId("sha256")}
            className="mono"
            value={draft.sha256}
            onChange={(e) => set("sha256", e.target.value)}
            spellCheck={false}
            autoComplete="off"
            aria-invalid={errors.sha256 ? true : undefined}
            aria-describedby={errors.sha256 ? `${fieldId("sha256")}-err` : undefined}
          />
          {errorFor("sha256")}
        </div>
      ) : (
        <div className="field">
          <label htmlFor={fieldId("signer")}>Firmante (Authenticode verificado)</label>
          <input
            id={fieldId("signer")}
            value={draft.signer}
            onChange={(e) => set("signer", e.target.value)}
            autoComplete="off"
            aria-invalid={errors.signer ? true : undefined}
            aria-describedby={errors.signer ? `${fieldId("signer")}-err` : undefined}
          />
          {errorFor("signer")}
        </div>
      )}

      <div className="field">
        <label htmlFor={fieldId("path")}>
          Ruta de la imagen {draft.kind === "sha256" ? "(opcional)" : ""}
        </label>
        <input
          id={fieldId("path")}
          className="mono"
          value={draft.path_prefix}
          onChange={(e) => set("path_prefix", e.target.value)}
          placeholder="C:\Program Files\Proveedor\app.exe"
          spellCheck={false}
          autoComplete="off"
          aria-invalid={errors.path_prefix ? true : undefined}
          aria-describedby={errors.path_prefix ? `${fieldId("path")}-err` : undefined}
        />
        {errors.path_prefix && (
          <span className="field-error" id={`${fieldId("path")}-err`}>
            {errors.path_prefix}
          </span>
        )}
      </div>

      <div className="field">
        <label htmlFor={fieldId("reason")}>Motivo</label>
        <textarea
          id={fieldId("reason")}
          value={draft.reason}
          onChange={(e) => set("reason", e.target.value)}
          rows={2}
          maxLength={500}
          aria-invalid={errors.reason ? true : undefined}
          aria-describedby={errors.reason ? `${fieldId("reason")}-err` : undefined}
        />
        {errorFor("reason")}
      </div>

      <div className="field-row">
        {hosts.length > 0 && (
          <div className="field">
            <label htmlFor={fieldId("host")}>Alcance</label>
            <select id={fieldId("host")} value={draft.host_id} onChange={(e) => set("host_id", e.target.value)}>
              <option value="">Todos los hosts</option>
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.hostname}
                </option>
              ))}
            </select>
          </div>
        )}
        <div className="field">
          <label htmlFor={fieldId("expires")}>Vence (opcional)</label>
          <input
            id={fieldId("expires")}
            type="datetime-local"
            value={draft.expires_at}
            onChange={(e) => set("expires_at", e.target.value)}
            aria-invalid={errors.expires_at ? true : undefined}
          />
          {errorFor("expires_at")}
        </div>
      </div>

      <ErrorMessage error={serverError} />

      <div className="form-buttons">
        {onCancel && (
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>
            Cancelar
          </button>
        )}
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? "Enviando…" : submitLabel}
        </button>
      </div>
      <p className="muted small">
        Pide tu código TOTP. En la Entrega 1 el cambio se aplica de inmediato, publica una versión nueva de la
        política y queda en la auditoría.
      </p>
    </form>
  );
}
