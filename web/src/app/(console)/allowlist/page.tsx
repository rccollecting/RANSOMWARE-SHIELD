"use client";

import type { AllowlistEntry } from "@shield/contracts";
import { useMemo, useState } from "react";
import { AllowlistForm } from "@/components/AllowlistForm";
import { Empty, ErrorMessage, PageHeader, PollStatus } from "@/components/States";
import { isCancelled, useTotp } from "@/components/TotpProvider";
import { api, toApiError, type ApiError } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

function describe(e: AllowlistEntry): string {
  return e.kind === "sha256" ? `SHA-256 ${e.sha256 ?? ""}` : `Firmante «${e.signer ?? ""}»`;
}

export default function AllowlistPage() {
  const poll = usePolling("allowlist", () => api.allowlist(), 0);
  const canManage = useCan("manage_allowlist");
  // Para el selector de alcance y para mostrar nombres en vez de IDs.
  const hostsPoll = usePolling("allowlist-hosts", () => api.hosts(), 0);
  const runWithTotp = useTotp();
  const [deleteError, setDeleteError] = useState<ApiError | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const hosts = useMemo(
    () => (hostsPoll.data?.hosts ?? []).map((h) => ({ id: h.id, hostname: h.hostname })),
    [hostsPoll.data],
  );
  const hostName = (id?: string) => (id ? (hosts.find((h) => h.id === id)?.hostname ?? id) : "Todos los hosts");
  const entries = poll.data?.entries;

  async function add(entry: AllowlistEntry) {
    await runWithTotp({ title: "Agregar a la allowlist", description: describe(entry) }, (code) =>
      api.addAllowlist(entry, code),
    );
    setNotice("Entrada agregada. Se publicó una versión nueva de la política.");
    await poll.refresh();
  }

  async function remove(entry: AllowlistEntry) {
    setDeleteError(null);
    setNotice(null);
    try {
      await runWithTotp({ title: "Quitar de la allowlist", description: describe(entry) }, (code) =>
        api.deleteAllowlist(entry.id, code),
      );
      setNotice("Entrada quitada. Se publicó una versión nueva de la política.");
      await poll.refresh();
    } catch (e) {
      if (!isCancelled(e)) setDeleteError(toApiError(e));
    }
  }

  return (
    <>
      <PageHeader title="Allowlist" />
      <p className="muted">
        Procesos que el agente no cuenta para el score: por SHA-256 exacto o por firmante verificado + ruta. Una ruta
        sola nunca alcanza.
      </p>
      {notice && (
        <div className="alert alert-ok" role="status">
          {notice}
        </div>
      )}
      {canManage && (
        <section className="card">
          <h2>Nueva entrada</h2>
          <AllowlistForm hosts={hosts} onSubmit={add} />
        </section>
      )}
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!entries}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      <ErrorMessage error={deleteError} />
      {entries &&
        (entries.length === 0 ? (
          <Empty>La allowlist está vacía.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Identificación</th>
                  <th scope="col">Ruta</th>
                  <th scope="col">Alcance</th>
                  <th scope="col">Motivo</th>
                  <th scope="col">Vence</th>
                  {canManage && <th scope="col">Acciones</th>}
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr key={e.id}>
                    <td className="mono small break">{describe(e)}</td>
                    <td className="mono small break">{e.path_prefix || "—"}</td>
                    <td>{hostName(e.host_id)}</td>
                    <td>{e.reason}</td>
                    <td>{formatDateTime(e.expires_at, "Nunca")}</td>
                    {canManage && (
                      <td>
                        <button type="button" className="btn btn-small btn-danger" onClick={() => void remove(e)}>
                          Quitar
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
    </>
  );
}
