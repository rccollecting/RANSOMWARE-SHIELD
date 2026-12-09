"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { LevelBadge, StatusBadge } from "@/components/Badges";
import { DecisionItem, SignalItem } from "@/components/Detections";
import { AllowlistOffer } from "@/components/incidents/AllowlistOffer";
import {
  ClassifyForm,
  CommentForm,
  IncidentEvents,
  IncidentHeaderInfo,
  IncidentResponse,
} from "@/components/incidents/IncidentParts";
import { Empty, ErrorMessage, Loading, PageHeader, StaleBanner } from "@/components/States";
import { useTotp } from "@/components/TotpProvider";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

function IncidentDetailView({ id }: { id: string }) {
  const poll = usePolling(`incident:${id}`, () => api.incident(id));
  const canClassify = useCan("classify_incident");
  const canComment = useCan("comment");
  const canAllowlist = useCan("manage_allowlist");
  const runWithTotp = useTotp();

  if (poll.loading) return <Loading />;
  const detail = poll.data;
  if (!detail) return <ErrorMessage error={poll.error} onRetry={() => void poll.refresh()} />;
  const { incident, events, decisions, signals } = detail;

  const sortedDecisions = decisions.slice().sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());
  const sortedSignals = signals.slice().sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());

  return (
    <>
      <PageHeader title={incident.title}>
        <LevelBadge level={incident.level} />
        <StatusBadge status={incident.status} />
        {incident.shadow && <span className="tag mode-shadow">Sombra</span>}
      </PageHeader>
      <p className="breadcrumb">
        <Link href="/incidents/">Incidentes</Link> / {incident.title}
      </p>
      {poll.stale && <StaleBanner updatedAt={poll.updatedAt} onRetry={() => void poll.refresh()} />}
      {poll.error && !poll.stale && <ErrorMessage error={poll.error} />}

      <div className="grid-2">
        <section className="card">
          <h2>Resumen</h2>
          <IncidentHeaderInfo incident={incident} />
        </section>
        <IncidentResponse incident={incident} />
      </div>

      {canClassify && (
        <section className="card">
          <h2>Clasificación</h2>
          <ClassifyForm
            key={incident.status}
            status={incident.status}
            onSubmit={async (change) => {
              await api.setIncidentStatus(incident.id, change);
              await poll.refresh();
            }}
          />
        </section>
      )}

      {incident.status === "false_positive" && (
        <AllowlistOffer
          signals={signals}
          incidentTitle={incident.title}
          canAdd={canAllowlist}
          onAdd={async (entry) => {
            await runWithTotp(
              {
                title: "Agregar a la allowlist",
                description:
                  entry.kind === "sha256" ? `SHA-256 ${entry.sha256}` : `Firmante «${entry.signer}» + ${entry.path_prefix}`,
              },
              (code) => api.addAllowlist(entry, code),
            );
          }}
        />
      )}

      <section className="card">
        <h2>Decisiones del agente</h2>
        {sortedDecisions.length === 0 ? (
          <p className="muted">Sin decisiones.</p>
        ) : (
          <ol className="timeline">
            {sortedDecisions.map((d) => (
              <li key={d.id} className="tl-decision">
                <time dateTime={d.ts} className="tl-time">
                  {formatDateTime(d.ts)}
                </time>
                <DecisionItem d={d} />
              </li>
            ))}
          </ol>
        )}
      </section>

      <section className="card">
        <h2>Señales ({sortedSignals.length})</h2>
        {sortedSignals.length === 0 ? (
          <p className="muted">Sin señales.</p>
        ) : (
          <ol className="timeline">
            {sortedSignals.map((s) => (
              <li key={s.id} className="tl-signal">
                <time dateTime={s.ts} className="tl-time">
                  {formatDateTime(s.ts)}
                </time>
                <SignalItem s={s} />
              </li>
            ))}
          </ol>
        )}
      </section>

      <section className="card">
        <h2>Eventos y comentarios</h2>
        {canComment && (
          <CommentForm
            onSubmit={async (text) => {
              await api.addComment(incident.id, text);
              await poll.refresh();
            }}
          />
        )}
        <IncidentEvents events={events} />
      </section>
    </>
  );
}

function FromQuery() {
  const id = useSearchParams().get("id");
  if (!id) return <Empty>Falta el identificador del incidente.</Empty>;
  return <IncidentDetailView key={id} id={id} />;
}

export default function IncidentDetailPage() {
  return (
    <Suspense fallback={<Loading />}>
      <FromQuery />
    </Suspense>
  );
}
