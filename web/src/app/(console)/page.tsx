"use client";

import type { Dashboard, Host, Incident, Level } from "@shield/contracts";
import Link from "next/link";
import { ConnectionStatus, LevelBadge } from "@/components/Badges";
import { hostHref } from "@/components/hosts/HostTable";
import { Icon, type IconName } from "@/components/Icon";
import { incidentHref } from "@/components/incidents/IncidentParts";
import { LiveIndicator, PageHeader, PollStatus } from "@/components/States";
import { api } from "@/lib/api";
import { LEVEL_LABEL, formatDateTime, formatRelative } from "@/lib/format";
import { usePolling } from "@/lib/usePolling";

const LEVEL_DESC: Level[] = ["critical", "high", "medium", "none"];
const LEVEL_RANK: Record<Level, number> = { critical: 3, high: 2, medium: 1, none: 0 };

function Kpi({
  label,
  value,
  href,
  icon,
  tone,
}: {
  label: string;
  value: number | string;
  href: string;
  icon: IconName;
  tone?: "warn" | "danger" | "ok";
}) {
  return (
    <li>
      <Link href={href} className={tone ? `kpi kpi-${tone}` : "kpi"}>
        <span className="kpi-icon">
          <Icon name={icon} size={22} />
        </span>
        <span className="kpi-body">
          <span className="kpi-value">{value}</span>
          <span className="kpi-label">{label}</span>
        </span>
      </Link>
    </li>
  );
}

/** Resumen en una frase: ¿hay algo para mirar ahora? */
function StatusHero({ d }: { d: Dashboard }) {
  const offline = d.hosts_total - d.hosts_online;
  const critical = (d.hosts_by_level.critical ?? 0) + (d.hosts_by_level.high ?? 0);

  if (d.hosts_total === 0) {
    return (
      <section className="hero hero-warn" aria-live="polite">
        <span className="hero-icon">
          <Icon name="hosts" size={26} />
        </span>
        <div className="hero-body">
          <p className="hero-title">Todavía no hay equipos protegidos</p>
          <p className="hero-text">Generá un token de enrolamiento e instalá el agente en el primer equipo.</p>
        </div>
        <div className="hero-actions">
          <Link href="/tokens/" className="btn btn-primary">
            Generar tokens
          </Link>
        </div>
      </section>
    );
  }

  if (d.incidents_open > 0 || critical > 0) {
    const parts: string[] = [];
    if (d.incidents_open > 0) parts.push(`${d.incidents_open} ${d.incidents_open === 1 ? "incidente abierto" : "incidentes abiertos"}`);
    if (critical > 0) parts.push(`${critical} ${critical === 1 ? "equipo" : "equipos"} en nivel alto o crítico`);
    return (
      <section className="hero hero-danger" aria-live="polite">
        <span className="hero-icon">
          <Icon name="incidents" size={26} />
        </span>
        <div className="hero-body">
          <p className="hero-title">Hay actividad para revisar</p>
          <p className="hero-text">{parts.join(" y ")}.</p>
        </div>
        <div className="hero-actions">
          <Link href="/incidents/?status=open" className="btn btn-primary">
            Revisar incidentes
          </Link>
        </div>
      </section>
    );
  }

  if (d.alerts_open > 0 || offline > 0) {
    const parts: string[] = [];
    if (d.alerts_open > 0) parts.push(`${d.alerts_open} ${d.alerts_open === 1 ? "alerta sin reconocer" : "alertas sin reconocer"}`);
    if (offline > 0) parts.push(`${offline} ${offline === 1 ? "equipo sin contacto" : "equipos sin contacto"}`);
    return (
      <section className="hero hero-warn" aria-live="polite">
        <span className="hero-icon">
          <Icon name="alerts" size={26} />
        </span>
        <div className="hero-body">
          <p className="hero-title">Sin incidentes, con algunos pendientes</p>
          <p className="hero-text">{parts.join(" y ")}.</p>
        </div>
        <div className="hero-actions">
          {d.alerts_open > 0 && (
            <Link href="/alerts/" className="btn">
              Ver alertas
            </Link>
          )}
          {offline > 0 && (
            <Link href="/hosts/?f=offline" className="btn">
              Ver equipos
            </Link>
          )}
        </div>
      </section>
    );
  }

  return (
    <section className="hero hero-ok" aria-live="polite">
      <span className="hero-icon">
        <Icon name="shield" size={26} />
      </span>
      <div className="hero-body">
        <p className="hero-title">Todo en orden</p>
        <p className="hero-text">
          {d.hosts_total === 1 ? "El equipo está" : `Los ${d.hosts_total} equipos están`} en línea, sin incidentes ni
          alertas pendientes.
        </p>
      </div>
    </section>
  );
}

function HostsByLevel({ byLevel, total }: { byLevel: Dashboard["hosts_by_level"]; total: number }) {
  return (
    <>
      <div className="level-stack" role="img" aria-label={LEVEL_DESC.map((l) => `${LEVEL_LABEL[l]}: ${byLevel[l] ?? 0}`).join(", ")}>
        {LEVEL_DESC.map((l) => {
          const n = byLevel[l] ?? 0;
          return n > 0 ? <span key={l} className={`bar-${l}`} style={{ width: `${(n / total) * 100}%` }} /> : null;
        })}
      </div>
      <ul className="level-legend">
        {LEVEL_DESC.map((l) => (
          <li key={l}>
            <Link href={`/hosts/?f=${l}`}>
              <span className={`legend-dot bar-${l}`} aria-hidden="true" />
              <span className="legend-label">{LEVEL_LABEL[l]}</span>
              <span className="legend-count">{byLevel[l] ?? 0}</span>
            </Link>
          </li>
        ))}
      </ul>
    </>
  );
}

function OpenIncidents({ incidents }: { incidents: Incident[] }) {
  if (incidents.length === 0) {
    return <p className="muted">No hay incidentes abiertos.</p>;
  }
  const shown = incidents
    .slice()
    .sort((a, b) => new Date(b.updated_at).getTime() - new Date(a.updated_at).getTime())
    .slice(0, 5);
  return (
    <>
      <ul className="list">
        {shown.map((i) => (
          <li key={i.id}>
            <Link href={incidentHref(i.id)} className="list-link">
              <LevelBadge level={i.level} />
              <span className="list-main">
                <span className="list-title">{i.hostname}</span>
                <span className="list-meta" title={formatDateTime(i.updated_at)}>
                  Score {i.max_score} · {formatRelative(i.updated_at)}
                </span>
              </span>
              <Icon name="chevron" size={18} />
            </Link>
          </li>
        ))}
      </ul>
      {incidents.length > shown.length && (
        <Link href="/incidents/?status=open" className="card-footer-link">
          Ver los {incidents.length} incidentes <Icon name="chevron" size={16} />
        </Link>
      )}
    </>
  );
}

function HostsNeedingAttention({ hosts }: { hosts: Host[] }) {
  const flagged = hosts
    .filter((h) => !h.online || h.level !== "none" || h.policy_version_applied < h.policy_version_current)
    .sort((a, b) => LEVEL_RANK[b.level] - LEVEL_RANK[a.level] || Number(a.online) - Number(b.online))
    .slice(0, 5);
  if (flagged.length === 0) {
    return <p className="muted">Todos los equipos están en línea, en nivel normal y con la política al día.</p>;
  }
  return (
    <ul className="list">
      {flagged.map((h) => (
        <li key={h.id}>
          <Link href={hostHref(h.id)} className="list-link">
            <LevelBadge level={h.level} />
            <span className="list-main">
              <span className="list-title">{h.hostname}</span>
              <span className="list-meta">
                {h.online ? (
                  h.policy_version_applied < h.policy_version_current ? (
                    `Política v${h.policy_version_applied} de v${h.policy_version_current}`
                  ) : (
                    `Score ${h.score}`
                  )
                ) : (
                  <ConnectionStatus online={false} lastSeen={h.last_seen_at} />
                )}
              </span>
            </span>
            <Icon name="chevron" size={18} />
          </Link>
        </li>
      ))}
    </ul>
  );
}

export default function DashboardPage() {
  const poll = usePolling("dashboard", () => api.dashboard());
  const openPoll = usePolling("dashboard-open-incidents", () => api.incidents({ status: "open" }), 10000);
  const hostsPoll = usePolling("dashboard-hosts", () => api.hosts(), 10000);
  const d = poll.data;
  const offline = d ? d.hosts_total - d.hosts_online : 0;

  return (
    <>
      <PageHeader
        title="Inicio"
        description="Estado de los equipos protegidos. Entrega 1: el agente registra lo que habría hecho, sin aislar ni terminar procesos."
        actions={<LiveIndicator updatedAt={poll.updatedAt} stale={poll.stale} />}
      >
        <span className="tag mode-shadow">Modo sombra</span>
      </PageHeader>
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!d}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      {d && (
        <>
          <StatusHero d={d} />
          <ul className="kpis">
            <Kpi
              label="Equipos en línea"
              value={`${d.hosts_online} / ${d.hosts_total}`}
              href="/hosts/"
              icon="hosts"
              tone={offline > 0 ? "warn" : d.hosts_total > 0 ? "ok" : undefined}
            />
            <Kpi
              label="Incidentes abiertos"
              value={d.incidents_open}
              href="/incidents/?status=open"
              icon="incidents"
              tone={d.incidents_open > 0 ? "danger" : "ok"}
            />
            <Kpi
              label="Alertas sin reconocer"
              value={d.alerts_open}
              href="/alerts/"
              icon="alerts"
              tone={d.alerts_open > 0 ? "warn" : "ok"}
            />
            <Kpi label="Política vigente" value={`v${d.policy_version}`} href="/policy/" icon="policy" />
          </ul>

          <div className="grid-2">
            <section className="card">
              <div className="card-head">
                <h2>Equipos por nivel de riesgo</h2>
                <span className="muted small">{d.hosts_total} en total</span>
              </div>
              {d.hosts_total === 0 ? (
                <p className="muted">
                  Todavía no hay equipos enrolados. Generá tokens en <Link href="/tokens/">Tokens de enrolamiento</Link>.
                </p>
              ) : (
                <HostsByLevel byLevel={d.hosts_by_level} total={d.hosts_total} />
              )}
            </section>
            <section className="card">
              <div className="card-head">
                <h2>Incidentes abiertos</h2>
                <Link href="/incidents/" className="small">
                  Ver todos
                </Link>
              </div>
              {openPoll.data ? (
                <OpenIncidents incidents={openPoll.data.incidents} />
              ) : (
                <p className="muted">{openPoll.error ? openPoll.error.message : "Cargando…"}</p>
              )}
            </section>
          </div>

          {d.hosts_total > 0 && (
            <section className="card">
              <div className="card-head">
                <h2>Equipos que requieren atención</h2>
                <Link href="/hosts/" className="small">
                  Ver todos
                </Link>
              </div>
              {hostsPoll.data ? (
                <HostsNeedingAttention hosts={hostsPoll.data.hosts} />
              ) : (
                <p className="muted">{hostsPoll.error ? hostsPoll.error.message : "Cargando…"}</p>
              )}
            </section>
          )}
        </>
      )}
    </>
  );
}
