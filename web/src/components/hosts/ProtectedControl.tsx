"use client";

import type { Host } from "@shield/contracts";
import { useState } from "react";
import { type ApiError, toApiError } from "@/lib/api";
import { ErrorMessage } from "../States";
import { isCancelled } from "../TotpProvider";

/**
 * Etiqueta `protegido`. Solo el owner ve el control (la API igual responde
 * 403 a cualquier otro). `onChange` pide el TOTP y hace el PATCH.
 */
export function ProtectedControl({
  host,
  canEdit,
  onChange,
}: {
  host: Pick<Host, "hostname" | "protected">;
  canEdit: boolean;
  onChange: (value: boolean) => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  async function toggle() {
    setBusy(true);
    setError(null);
    try {
      await onChange(!host.protected);
    } catch (e) {
      if (!isCancelled(e)) setError(toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card protected-card" aria-labelledby="protected-title">
      <h2 id="protected-title">Etiqueta protegido</h2>
      <p>
        {host.protected ? (
          <>
            <span className="tag tag-protected">Protegido</span> Este host nunca se aísla en forma automática.
          </>
        ) : (
          <>Este host no está marcado como protegido.</>
        )}
      </p>
      {canEdit ? (
        <>
          <button type="button" className="btn" onClick={() => void toggle()} disabled={busy}>
            {host.protected ? "Quitar la etiqueta protegido" : "Marcar como protegido"}
          </button>
          <p className="muted small">
            Pide tu código TOTP. En la Entrega 1 se aplica de inmediato con una versión nueva de la política y queda
            auditado con tu usuario.
          </p>
          <ErrorMessage error={error} />
        </>
      ) : (
        <p className="muted small">Solo un owner puede cambiar esta etiqueta.</p>
      )}
    </section>
  );
}
