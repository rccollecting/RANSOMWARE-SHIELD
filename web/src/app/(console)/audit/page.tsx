"use client";

import { useState } from "react";
import { Empty, NoPermission, PageHeader, PollStatus } from "@/components/States";
import { api } from "@/lib/api";
import { formatDateTime, shortHash } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

const LIMITS = [100, 200, 500, 1000];

function detailText(detail: unknown): string {
  if (detail === undefined || detail === null) return "";
  if (typeof detail === "string") return detail;
  try {
    const s = JSON.stringify(detail);
    return s.length > 300 ? `${s.slice(0, 300)}…` : s;
  } catch {
    return "";
  }
}

function Audit() {
  const [limit, setLimit] = useState(200);
  const poll = usePolling(`audit:${limit}`, () => api.audit(limit), 30000);
  const data = poll.data;

  return (
    <>
      <PageHeader title="Auditoría">
        {data &&
          (data.chain_ok ? (
            <span className="chain chain-ok" role="status">
              ✓ Cadena íntegra
            </span>
          ) : (
            <span className="chain chain-broken" role="alert">
              ✗ Cadena rota: posible manipulación del registro
            </span>
          ))}
      </PageHeader>
      <p className="muted">
        Registro solo de agregado. Cada entrada guarda el hash de la anterior; si alguien edita o borra una, la
        cadena se rompe.
      </p>
      {data && !data.chain_ok && (
        <div className="alert alert-critical" role="alert">
          La verificación de la cadena de hashes falló. Seguí el runbook de respuesta a compromiso.
        </div>
      )}
      <div className="filters">
        <label className="field-inline">
          <span>Mostrar</span>
          <select value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
            {LIMITS.map((l) => (
              <option key={l} value={l}>
                últimas {l}
              </option>
            ))}
          </select>
        </label>
      </div>
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!data}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      {data &&
        (data.entries.length === 0 ? (
          <Empty>No hay entradas de auditoría.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table table-compact">
              <thead>
                <tr>
                  <th scope="col">#</th>
                  <th scope="col">Fecha</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Acción</th>
                  <th scope="col">Objetivo</th>
                  <th scope="col">Detalle</th>
                  <th scope="col">IP</th>
                  <th scope="col">Hash</th>
                </tr>
              </thead>
              <tbody>
                {data.entries.map((e) => (
                  <tr key={e.id}>
                    <td className="num">{e.id}</td>
                    <td>{formatDateTime(e.ts)}</td>
                    <td>{e.actor ?? <span className="muted">sistema</span>}</td>
                    <td className="mono small">{e.action}</td>
                    <td className="small break">{e.target ?? "—"}</td>
                    <td className="mono small break">{detailText(e.detail)}</td>
                    <td className="mono small">{e.ip ?? "—"}</td>
                    <td className="mono small" title={`hash ${e.hash}\nanterior ${e.prev_hash}`}>
                      {shortHash(e.hash)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
    </>
  );
}

export default function AuditPage() {
  const canView = useCan("view_audit");
  return canView ? <Audit /> : <NoPermission />;
}
