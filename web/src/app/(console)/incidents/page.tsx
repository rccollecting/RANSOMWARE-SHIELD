"use client";

import type { IncidentStatus } from "@shield/contracts";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { IncidentTable } from "@/components/incidents/IncidentParts";
import { Empty, LiveIndicator, Loading, PageHeader, PollStatus } from "@/components/States";
import { api } from "@/lib/api";
import { STATUS_LABEL } from "@/lib/format";
import { usePolling } from "@/lib/usePolling";

const FILTERS: { value: "" | IncidentStatus; label: string }[] = [
  { value: "", label: "Todos" },
  { value: "open", label: STATUS_LABEL.open },
  { value: "awaiting_approval", label: STATUS_LABEL.awaiting_approval },
  { value: "contained", label: STATUS_LABEL.contained },
  { value: "resolved", label: STATUS_LABEL.resolved },
  { value: "false_positive", label: STATUS_LABEL.false_positive },
];

function isStatus(v: string | null): v is IncidentStatus {
  return FILTERS.some((f) => f.value !== "" && f.value === v);
}

function Incidents() {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const rawStatus = params.get("status");
  const status: "" | IncidentStatus = isStatus(rawStatus) ? rawStatus : "";
  const hostId = params.get("host_id") ?? "";

  const poll = usePolling(`incidents:${status}:${hostId}`, () =>
    api.incidents({ status: status || undefined, host_id: hostId || undefined }),
  );

  function setStatus(v: string) {
    const next = new URLSearchParams(params.toString());
    if (v) next.set("status", v);
    else next.delete("status");
    const qs = next.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }

  const incidents = poll.data?.incidents;
  const hostName = hostId ? incidents?.[0]?.hostname : undefined;

  return (
    <>
      <PageHeader
        title="Incidentes"
        description="Cada incidente agrupa las decisiones del agente sobre un equipo. Revisalo y clasificalo como resuelto o falso positivo."
        actions={<LiveIndicator updatedAt={poll.updatedAt} stale={poll.stale} />}
      />
      <div className="toolbar">
        <div className="chips" role="group" aria-label="Filtrar por estado">
          {FILTERS.map((f) => (
            <button
              key={f.value || "all"}
              type="button"
              className="chip"
              aria-pressed={f.value === status}
              onClick={() => setStatus(f.value)}
            >
              {f.label}
            </button>
          ))}
        </div>
        {hostId && (
          <span className="tag">
            Equipo: {hostName ?? "seleccionado"} ·{" "}
            <Link href={status ? `/incidents/?status=${status}` : "/incidents/"}>quitar filtro</Link>
          </span>
        )}
      </div>
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!incidents}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      {incidents &&
        (incidents.length === 0 ? (
          <Empty icon={status ? "search" : "shield"}>
            {status ? `No hay incidentes en estado «${STATUS_LABEL[status]}».` : "No hay incidentes. Buena noticia."}
          </Empty>
        ) : (
          <IncidentTable incidents={incidents} />
        ))}
    </>
  );
}

export default function IncidentsPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Incidents />
    </Suspense>
  );
}
