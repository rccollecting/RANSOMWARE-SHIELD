import type { Host } from "@shield/contracts";
import Link from "next/link";
import { ConnectionStatus, LevelBadge, ModeTag, ProtectedTag } from "../Badges";
import { canaryLocationLabel } from "@/lib/format";

export function PolicyVersions({ applied, current }: { applied: number; current: number }) {
  const behind = applied < current;
  return (
    <span className={behind ? "policy-behind" : undefined}>
      v{applied} / v{current}
      {behind && <span className="tag tag-warn">pendiente</span>}
    </span>
  );
}

export function SkippedCanaries({ locations }: { locations: string[] }) {
  if (locations.length === 0) return <span className="muted">Ninguno</span>;
  return <span>{locations.map(canaryLocationLabel).join(", ")}</span>;
}

export function hostHref(id: string): string {
  return `/hosts/detail/?id=${encodeURIComponent(id)}`;
}

/** Lista de hosts: toda la fila abre el detalle; en el celular cada fila es una tarjeta. */
export function HostTable({ hosts }: { hosts: Host[] }) {
  return (
    <div className="table-wrap">
      <table className="table table-responsive table-clickable">
        <thead>
          <tr>
            <th scope="col">Host</th>
            <th scope="col">Nivel</th>
            <th scope="col" className="num">
              Score
            </th>
            <th scope="col">Conexión</th>
            <th scope="col" className="hide-sm">
              Modo
            </th>
            <th scope="col">Protegido</th>
            <th scope="col" title="Versión aplicada en el equipo / versión vigente">
              Política
            </th>
            <th scope="col">Canarios salteados</th>
            <th scope="col" className="hide-sm">
              Agente
            </th>
          </tr>
        </thead>
        <tbody>
          {hosts.map((h) => (
            <tr key={h.id} className={h.online ? undefined : "row-offline"}>
              <th scope="row">
                <Link href={hostHref(h.id)} className="row-link nowrap">
                  {h.hostname}
                </Link>
                <span className="cell-sub">{h.os_version}</span>
              </th>
              <td data-label="Nivel">
                <LevelBadge level={h.level} />
              </td>
              <td className="num" data-label="Score">
                <span>
                  <span className="score">{h.score}</span>
                  <span className="cell-sub nowrap">máx. 24 h: {h.max_score_24h}</span>
                </span>
              </td>
              <td data-label="Conexión">
                <ConnectionStatus online={h.online} lastSeen={h.last_seen_at} />
              </td>
              <td className="hide-sm" data-label="Modo">
                <ModeTag mode={h.mode} />
              </td>
              <td data-label="Protegido">
                <ProtectedTag value={h.protected} />
              </td>
              <td data-label="Política" className="nowrap">
                <PolicyVersions applied={h.policy_version_applied} current={h.policy_version_current} />
              </td>
              <td data-label="Canarios salteados">
                <SkippedCanaries locations={h.skipped_canary_locations} />
              </td>
              <td className="mono small hide-sm" data-label="Agente">
                {h.agent_version}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
