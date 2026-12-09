"use client";

import type { Alert } from "@shield/contracts";
import Link from "next/link";
import { useState } from "react";
import { Icon } from "@/components/Icon";
import { Empty, ErrorMessage, LiveIndicator, PageHeader, PollStatus } from "@/components/States";
import { useToast } from "@/components/Toast";
import { api, toApiError, type ApiError } from "@/lib/api";
import { ALERT_KIND_LABEL, formatDateTime, formatRelative } from "@/lib/format";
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
  const notify = useToast();
  const [showAcked, setShowAcked] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<ApiError | null>(null);

  const all = poll.data?.alerts;
  const pending = (all ?? []).filter((a) => !a.acknowledged).length;
  const alerts = (all ?? [])
    .filter((a) => showAcked || !a.acknowledged)
    .sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());

  async function ack(a: Alert) {
    setBusyId(a.id);
    setError(null);
    try {
      await api.ackAlert(a.id);
      notify(`Alerta reconocida${a.hostname ? ` (${a.hostname})` : ""}.`);
      await poll.refresh();
    } catch (e) {
      setError(toApiError(e));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <PageHeader
        title="Alertas"
        description="Rechazos de política por guardrail o por firma, manipulación del agente y equipos que dejaron de enviar heartbeat."
        actions={<LiveIndicator updatedAt={poll.updatedAt} stale={poll.stale} />}
      />
      <div className="toolbar">
        <div className="chips" role="group" aria-label="Qué alertas mostrar">
          <button type="button" className="chip" aria-pressed={!showAcked} onClick={() => setShowAcked(false)}>
            Sin reconocer <span className="chip-count">{pending}</span>
          </button>
          <button type="button" className="chip" aria-pressed={showAcked} onClick={() => setShowAcked(true)}>
            Todas <span className="chip-count">{all?.length ?? 0}</span>
          </button>
        </div>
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
          <Empty icon="check">{showAcked ? "No hay alertas." : "No hay alertas sin reconocer. Todo al día."}</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table table-responsive">
              <thead>
                <tr>
                  <th scope="col">Tipo</th>
                  <th scope="col">Fecha</th>
                  <th scope="col">Host</th>
                  <th scope="col">Detalle</th>
                  <th scope="col">Estado</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={a.id} className={a.acknowledged ? "row-muted" : undefined}>
                    <th scope="row">
                      <span className={`badge prio-${PRIORITY[a.kind] ?? "medium"}`}>
                        {ALERT_KIND_LABEL[a.kind] ?? a.kind}
                      </span>
                    </th>
                    <td data-label="Fecha" className="nowrap">
                      <time dateTime={a.ts} title={formatDateTime(a.ts)}>
                        {formatRelative(a.ts)}
                      </time>
                    </td>
                    <td data-label="Host">
                      {a.host_id ? (
                        <Link href={`/hosts/detail/?id=${encodeURIComponent(a.host_id)}`}>{a.hostname ?? a.host_id}</Link>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td data-label="Detalle" className="cell-block">
                      {a.message}
                    </td>
                    <td data-label="Estado">
                      {a.acknowledged ? (
                        <span className="tag tag-ok">Reconocida</span>
                      ) : canAck ? (
                        <button
                          type="button"
                          className="btn btn-small"
                          onClick={() => void ack(a)}
                          disabled={busyId === a.id}
                        >
                          <Icon name="check" size={16} />
                          Reconocer
                        </button>
                      ) : (
                        <span className="tag tag-warn">Pendiente</span>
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
