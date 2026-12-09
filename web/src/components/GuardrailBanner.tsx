"use client";

import type { Alert } from "@shield/contracts";
import Link from "next/link";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { usePolling } from "@/lib/usePolling";

/** Alertas de prioridad alta: un agente rechazó la política por guardrail. */
export function guardrailAlerts(alerts: Alert[]): Alert[] {
  return alerts.filter((a) => a.kind === "policy_rejected_guardrail" && !a.acknowledged);
}

export function GuardrailBannerView({ alerts }: { alerts: Alert[] }) {
  const open = guardrailAlerts(alerts);
  if (open.length === 0) return null;
  const shown = open.slice(0, 3);
  return (
    <div className="alert alert-critical guardrail-banner" role="alert">
      <strong>
        Prioridad alta: {open.length === 1 ? "un agente rechazó" : `${open.length} agentes rechazaron`} la política
        por violar un guardrail.
      </strong>{" "}
      Puede ser un error de configuración o un servidor comprometido.
      <ul>
        {shown.map((a) => (
          <li key={a.id}>
            {a.hostname ? <strong>{a.hostname}: </strong> : null}
            {a.message} <span className="muted">({formatDateTime(a.ts)})</span>
          </li>
        ))}
      </ul>
      {open.length > shown.length && <p>Y {open.length - shown.length} más.</p>}
      <Link href="/alerts/">Ver alertas</Link>
    </div>
  );
}

export function GuardrailBanner() {
  const { data } = usePolling("alerts-banner", () => api.alerts(), 15000);
  return <GuardrailBannerView alerts={data?.alerts ?? []} />;
}
