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

export function HostTable({ hosts }: { hosts: Host[] }) {
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Host</th>
            <th scope="col">Nivel</th>
            <th scope="col" className="num">
              Score
            </th>
            <th scope="col">Conexión</th>
            <th scope="col">Modo</th>
            <th scope="col">Protegido</th>
            <th scope="col">Política aplicada / vigente</th>
            <th scope="col">Canarios salteados</th>
            <th scope="col">Agente</th>
          </tr>
        </thead>
        <tbody>
          {hosts.map((h) => (
            <tr key={h.id} className={h.online ? undefined : "row-offline"}>
              <th scope="row">
                <Link href={hostHref(h.id)}>{h.hostname}</Link>
                <div className="muted small">{h.os_version}</div>
              </th>
              <td>
                <LevelBadge level={h.level} />
              </td>
              <td className="num">
                <span className="score">{h.score}</span>
                <div className="muted small">máx. 24 h: {h.max_score_24h}</div>
              </td>
              <td>
                <ConnectionStatus online={h.online} lastSeen={h.last_seen_at} />
              </td>
              <td>
                <ModeTag mode={h.mode} />
              </td>
              <td>
                <ProtectedTag value={h.protected} />
              </td>
              <td>
                <PolicyVersions applied={h.policy_version_applied} current={h.policy_version_current} />
              </td>
              <td>
                <SkippedCanaries locations={h.skipped_canary_locations} />
              </td>
              <td className="mono small">{h.agent_version}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
