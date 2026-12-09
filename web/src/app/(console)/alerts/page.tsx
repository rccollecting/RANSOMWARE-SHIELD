"use client";

import type { Alert } from "@shield/contracts";
import Link from "next/link";
import { useState } from "react";
import { Empty, ErrorMessage, PageHeader, PollStatus } from "@/components/States";
import { api, toApiError, type ApiError } from "@/lib/api";
import { ALERT_KIND_LABEL, formatDateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

const PRIORITY: Record<Alert["kind"], "critical" | "high" | "medium"> = {
  policy_rejected_guardrail: "critical",
  policy_rejected_signature: "critical",
  tamper: "high",
  heartbeat_lost: "medium",
};

export default function AlertsPage() {
  const poll = usePolling("alerts", () => api.alerts());
  const canAck = useCan("ack_alert");
  const [showAcked, setShowAcked] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);

  const all = poll.data?.alerts;
  const alerts = (all ?? [])
    .filter((a) => showAcked || !a.acknowledged)
    .sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());

  async function ack(id: string) {
    setBusyId(id);
    setError(null);
    try {
      await api.ackAlert(id);
      await poll.refresh();
    } catch (e) {
      setError(toApiError(e));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <PageHeader title="Alertas" />
      <p className="muted">
        Rechazos de política por guardrail o por firma, manipulación del agente y hosts que dejaron de enviar
        heartbeat.
      </p>
      <div className="filters">
        <label className="check">
          <input type="checkbox" checked={showAcked} onChange={(e) => setShowAcked(e.target.checked)} /> Mostrar
          también las reconocidas
        </label>
      </div>
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!all}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      <ErrorMessage error={error} />
      {all &&
        (alerts.length === 0 ? (
          <Empty>{showAcked ? "No hay alertas." : "No hay alertas sin reconocer."}</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Fecha</th>
                  <th scope="col">Tipo</th>
                  <th scope="col">Host</th>
                  <th scope="col">Detalle</th>
                  <th scope="col">Estado</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id} className={a.acknowledged ? "row-muted" : undefined}>
                    <td>{formatDateTime(a.ts)}</td>
                    <td>
                      <span className={`badge prio-${PRIORITY[a.kind] ?? "medium"}`}>
                        {ALERT_KIND_LABEL[a.kind] ?? a.kind}
                      </span>
                    </td>
                    <td>
                      {a.host_id ? (
                        <Link href={`/hosts/detail/?id=${encodeURIComponent(a.host_id)}`}>{a.hostname ?? a.host_id}</Link>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td>{a.message}</td>
                    <td>
                      {a.acknowledged ? (
                        <span className="muted">Reconocida</span>
                      ) : canAck ? (
                        <button
                          type="button"
                          className="btn btn-small"
                          onClick={() => void ack(a.id)}
                          disabled={busyId === a.id}
                        >
                          Reconocer
                        </button>
                      ) : (
                        <span>Pendiente</span>
                      )}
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
