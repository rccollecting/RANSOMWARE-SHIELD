"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";
import { ConnectionStatus, LevelBadge, ModeTag } from "@/components/Badges";
import { DetectionTimeline } from "@/components/Detections";
import { PolicyVersions, SkippedCanaries } from "@/components/hosts/HostTable";
import { ProtectedControl } from "@/components/hosts/ProtectedControl";
import { DEFAULT_THRESHOLDS, ScoreChart, type ScorePoint } from "@/components/ScoreChart";
import { Icon } from "@/components/Icon";
import { Empty, ErrorMessage, LiveIndicator, Loading, PageHeader, StaleBanner } from "@/components/States";
import { useToast } from "@/components/Toast";
import { useTotp } from "@/components/TotpProvider";
import { api } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

const RANGES = [
  { hours: 1, label: "1 h" },
  { hours: 6, label: "6 h" },
  { hours: 24, label: "24 h" },
  { hours: 72, label: "3 días" },
  { hours: 168, label: "7 días" },
];

function HostDetail({ id }: { id: string }) {
  const [hours, setHours] = useState(24);
  const hostPoll = usePolling(`host:${id}`, () => api.host(id));
  const tlPoll = usePolling(`timeline:${id}:${hours}`, () => api.timeline(id, hours));
  const policyPoll = usePolling("policy-thresholds", () => api.policy(), 60000);
  const canEdit = useCan("edit_protected");
  const runWithTotp = useTotp();
  const notify = useToast();

  const host = hostPoll.data;
  const timeline = tlPoll.data;
  const updatedAt = tlPoll.updatedAt;

  const thresholds = useMemo(() => {
    const t = policyPoll.data?.body.thresholds;
    return t ? { medium: DEFAULT_THRESHOLDS.medium, high: t.high, critical: t.critical } : DEFAULT_THRESHOLDS;
  }, [policyPoll.data]);

  const chart = useMemo(() => {
    const to = updatedAt ?? new Date(0);
    const from = new Date(to.getTime() - hours * 3_600_000);
    const points: ScorePoint[] = (timeline?.decisions ?? []).map((d) => ({ ts: d.ts, score: d.score, level: d.level }));
    if (host && updatedAt) points.push({ ts: updatedAt.toISOString(), score: host.score, level: host.level });
    return { from, to, points };
  }, [timeline, host, hours, updatedAt]);

  if (hostPoll.loading) return <Loading />;
  if (!host) return <ErrorMessage error={hostPoll.error} onRetry={() => void hostPoll.refresh()} />;

  async function setProtected(value: boolean) {
    if (!host) return;
    await runWithTotp(
      {
        title: value ? `Marcar ${host.hostname} como protegido` : `Quitar la etiqueta protegido de ${host.hostname}`,
        description: "Publica una versión nueva de la política y queda en la auditoría.",
      },
      (code) => api.setHostProtected(host.id, value, code),
    );
    notify(value ? `${host.hostname} quedó marcado como protegido.` : `${host.hostname} ya no está marcado como protegido.`);
    await hostPoll.refresh();
  }

  const stale = hostPoll.stale || tlPoll.stale;
  const sensors = Object.entries(host.sensors);

  return (
    <>
      <PageHeader
        title={host.hostname}
        back={{ href: "/hosts/", label: "Hosts" }}
        description={
          <>
            {host.os_version} · agente {host.agent_version}
          </>
        }
        actions={
          <>
            <LiveIndicator updatedAt={hostPoll.updatedAt} stale={stale} />
            <Link href={`/incidents/?host_id=${encodeURIComponent(host.id)}`} className="btn">
              <Icon name="incidents" size={18} />
              Ver incidentes
            </Link>
          </>
        }
      >
        <LevelBadge level={host.level} />
        <span className="score-big" aria-label={`Score ${host.score}`}>
          {host.score}
        </span>
        <ModeTag mode={host.mode} />
        {host.protected && <span className="tag tag-protected">Protegido</span>}
      </PageHeader>
      {stale && <StaleBanner updatedAt={hostPoll.updatedAt} onRetry={() => void hostPoll.refresh()} />}
      {hostPoll.error && !hostPoll.stale && <ErrorMessage error={hostPoll.error} />}

      <div className="grid-2">
        <section className="card">
          <h2>Estado</h2>
          <dl className="kv">
            <div>
              <dt>Conexión</dt>
              <dd>
                <ConnectionStatus online={host.online} lastSeen={host.last_seen_at} />
              </dd>
            </div>
            <div>
              <dt>Último heartbeat</dt>
              <dd>{formatDateTime(host.last_seen_at, "nunca")}</dd>
            </div>
            <div>
              <dt>Score máximo 24 h</dt>
              <dd>{host.max_score_24h}</dd>
            </div>
            <div>
              <dt>Aislamiento</dt>
              <dd>{host.isolation_state || "—"}</dd>
            </div>
            <div>
              <dt>Política aplicada / vigente</dt>
              <dd>
                <PolicyVersions applied={host.policy_version_applied} current={host.policy_version_current} />
              </dd>
            </div>
            <div>
              <dt>Canarios salteados</dt>
              <dd>
                <SkippedCanaries locations={host.skipped_canary_locations} />
              </dd>
            </div>
            <div>
              <dt>Sistema operativo</dt>
              <dd>{host.os_version}</dd>
            </div>
            <div>
              <dt>Versión del agente</dt>
              <dd className="mono">{host.agent_version}</dd>
            </div>
            <div>
              <dt>Enrolado</dt>
              <dd>{formatDateTime(host.enrolled_at)}</dd>
            </div>
          </dl>
        </section>
        <div className="stack">
          <ProtectedControl host={host} canEdit={canEdit} onChange={setProtected} />
          <section className="card">
            <h2>Sensores</h2>
            {sensors.length === 0 ? (
              <p className="muted">El agente no informó sensores.</p>
            ) : (
              <ul className="sensor-grid">
                {sensors.map(([name, status]) => {
                  const ok = /^(ok|running|activo|up)$/i.test(status);
                  return (
                    <li key={name} className={ok ? undefined : "sensor-warn-item"}>
                      <span className="sensor-name">{name}</span>
                      <span className={ok ? "sensor-ok" : "sensor-warn"}>
                        {ok ? <Icon name="check" size={16} /> : null}
                        <span className={ok ? "sr-only" : undefined}>{status}</span>
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>
      </div>

      <section className="card">
        <div className="card-head">
          <h2>Curva del score</h2>
          <div className="segmented" role="group" aria-label="Período">
            {RANGES.map((r) => (
              <button
                key={r.hours}
                type="button"
                className={r.hours === hours ? "active" : undefined}
                aria-pressed={r.hours === hours}
                onClick={() => setHours(r.hours)}
              >
                {r.label}
              </button>
            ))}
          </div>
        </div>
        {tlPoll.loading ? (
          <Loading />
        ) : (
          <ScoreChart points={chart.points} from={chart.from} to={chart.to} thresholds={thresholds} />
        )}
      </section>

      <section className="card">
        <h2>Línea de tiempo: señales y decisiones</h2>
        {tlPoll.loading && <Loading />}
        {tlPoll.error && !timeline && <ErrorMessage error={tlPoll.error} onRetry={() => void tlPoll.refresh()} />}
        {timeline && <DetectionTimeline signals={timeline.signals} decisions={timeline.decisions} />}
      </section>
    </>
  );
}

function HostDetailFromQuery() {
  const id = useSearchParams().get("id");
  if (!id) return <Empty>Falta el identificador del host.</Empty>;
  return <HostDetail key={id} id={id} />;
}

export default function HostDetailPage() {
  return (
    <Suspense fallback={<Loading />}>
      <HostDetailFromQuery />
    </Suspense>
  );
}
