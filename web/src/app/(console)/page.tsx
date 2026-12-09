"use client";

import type { Dashboard, Level } from "@shield/contracts";
import Link from "next/link";
import { LevelBadge } from "@/components/Badges";
import { PageHeader, PollStatus } from "@/components/States";
import { api } from "@/lib/api";
import { LEVELS, LEVEL_LABEL } from "@/lib/format";
import { usePolling } from "@/lib/usePolling";

function Tile({ label, value, href, tone }: { label: string; value: number | string; href?: string; tone?: string }) {
  const body = (
    <>
      <span className="tile-value">{value}</span>
      <span className="tile-label">{label}</span>
    </>
  );
  return (
    <li className={`tile ${tone ? `tile-${tone}` : ""}`}>
      {href ? (
        <Link href={href} className="tile-link">
          {body}
        </Link>
      ) : (
        <div className="tile-link">{body}</div>
      )}
    </li>
  );
}

function HostsByLevel({ byLevel, total }: { byLevel: Dashboard["hosts_by_level"]; total: number }) {
  const max = Math.max(1, ...LEVELS.map((l) => byLevel[l] ?? 0));
  return (
    <table className="level-bars">
      <caption className="sr-only">Hosts por nivel de riesgo</caption>
      <thead className="sr-only">
        <tr>
          <th scope="col">Nivel</th>
          <th scope="col">Hosts</th>
          <th scope="col">Proporción</th>
        </tr>
      </thead>
      <tbody>
        {LEVELS.map((level: Level) => {
          const n = byLevel[level] ?? 0;
          const pct = total > 0 ? Math.round((n / total) * 100) : 0;
          return (
            <tr key={level}>
              <th scope="row">
                <LevelBadge level={level} />
              </th>
              <td className="num">{n}</td>
              <td className="bar-cell" title={`${LEVEL_LABEL[level]}: ${n} hosts (${pct} %)`}>
                {n > 0 && <span className={`bar bar-${level}`} style={{ width: `${(n / max) * 100}%` }} />}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

export default function DashboardPage() {
  const poll = usePolling("dashboard", () => api.dashboard());
  const d = poll.data;

  return (
    <>
      <PageHeader title="Inicio">
        <span className="tag mode-shadow">Entrega 1: modo sombra</span>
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
          <ul className="tiles">
            <Tile label="Hosts totales" value={d.hosts_total} href="/hosts/" />
            <Tile label="Hosts en línea" value={`${d.hosts_online} / ${d.hosts_total}`} href="/hosts/" />
            <Tile
              label="Incidentes abiertos"
              value={d.incidents_open}
              href="/incidents/?status=open"
              tone={d.incidents_open > 0 ? "warn" : undefined}
            />
            <Tile
              label="Alertas sin reconocer"
              value={d.alerts_open}
              href="/alerts/"
              tone={d.alerts_open > 0 ? "warn" : undefined}
            />
            <Tile label="Versión de política" value={`v${d.policy_version}`} href="/policy/" />
          </ul>
          <section className="card">
            <h2>Hosts por nivel</h2>
            {d.hosts_total === 0 ? (
              <p className="muted">
                Todavía no hay hosts enrolados. Generá tokens en <Link href="/tokens/">Tokens de enrolamiento</Link>.
              </p>
            ) : (
              <HostsByLevel byLevel={d.hosts_by_level} total={d.hosts_total} />
            )}
          </section>
          <p className="muted small">
            Se actualiza cada 5 s. En la Entrega 1 el agente no aísla ni termina procesos: registra lo que habría hecho.
          </p>
        </>
      )}
    </>
  );
}
