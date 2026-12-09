"use client";

import type { IncidentStatus } from "@shield/contracts";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { IncidentTable } from "@/components/incidents/IncidentParts";
import { Empty, Loading, PageHeader, PollStatus } from "@/components/States";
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
    router.replace(qs ? `${pathname}?${qs}` : pathname);
  }

  const incidents = poll.data?.incidents;

  return (
    <>
      <PageHeader title="Incidentes" />
      <div className="filters">
        <div className="segmented" role="group" aria-label="Filtrar por estado">
          {FILTERS.map((f) => (
            <button
              key={f.value || "all"}
              type="button"
              className={f.value === status ? "active" : undefined}
              aria-pressed={f.value === status}
              onClick={() => setStatus(f.value)}
            >
              {f.label}
            </button>
          ))}
        </div>
        {hostId && (
          <span className="muted">
            Filtrado por host · <Link href={status ? `/incidents/?status=${status}` : "/incidents/"}>quitar filtro</Link>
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
          <Empty>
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
