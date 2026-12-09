"use client";

import { useState } from "react";
import { Icon } from "@/components/Icon";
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
      <PageHeader
        title="Auditoría"
        description="Registro solo de agregado. Cada entrada guarda el hash de la anterior; si alguien edita o borra una, la cadena se rompe."
        actions={
          <label className="field-inline">
            <span className="small muted">Mostrar</span>
            <select value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
              {LIMITS.map((l) => (
                <option key={l} value={l}>
                  últimas {l}
                </option>
              ))}
            </select>
          </label>
        }
      >
        {data &&
          (data.chain_ok ? (
            <span className="chain chain-ok" role="status">
              <Icon name="check" size={16} /> Cadena íntegra
            </span>
          ) : (
            <span className="chain chain-broken" role="alert">
              <Icon name="error" size={16} /> Cadena rota: posible manipulación del registro
            </span>
          ))}
      </PageHeader>
      {data && !data.chain_ok && (
        <div className="alert alert-critical" role="alert">
          La verificación de la cadena de hashes falló. Seguí el runbook de respuesta a compromiso.
        </div>
      )}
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
          <Empty icon="audit">No hay entradas de auditoría.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table table-compact table-responsive">
              <thead>
                <tr>
                  <th scope="col">Acción</th>
                  <th scope="col" className="num">
                    #
                  </th>
                  <th scope="col">Fecha</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Objetivo</th>
                  <th scope="col">Detalle</th>
                  <th scope="col">IP</th>
                  <th scope="col">Hash</th>
                </tr>
              </thead>
              <tbody>
                {data.entries.map((e) => (
                  <tr key={e.id}>
                    <th scope="row" className="mono small">
                      {e.action}
                    </th>
                    <td className="num" data-label="#">
                      {e.id}
                    </td>
                    <td data-label="Fecha" className="nowrap">
                      {formatDateTime(e.ts)}
                    </td>
                    <td data-label="Actor">{e.actor ?? <span className="muted">sistema</span>}</td>
                    <td className="small break cell-block" data-label="Objetivo">
                      {e.target ?? "—"}
                    </td>
                    <td className="mono small break cell-block" data-label="Detalle">
                      {detailText(e.detail)}
                    </td>
                    <td className="mono small" data-label="IP">
                      {e.ip ?? "—"}
                    </td>
                    <td className="mono small" data-label="Hash" title={`hash ${e.hash}\nanterior ${e.prev_hash}`}>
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
