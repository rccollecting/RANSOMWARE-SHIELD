"use client";

import type { Host, Level } from "@shield/contracts";
import { useMemo, useState } from "react";
import { HostTable } from "@/components/hosts/HostTable";
import { Empty, PageHeader, PollStatus } from "@/components/States";
import { api } from "@/lib/api";
import { LEVELS, LEVEL_LABEL } from "@/lib/format";
import { usePolling } from "@/lib/usePolling";

const LEVEL_ORDER: Record<Level, number> = { critical: 3, high: 2, medium: 1, none: 0 };

function sortHosts(hosts: Host[]): Host[] {
  return hosts.slice().sort(
    (a, b) =>
      LEVEL_ORDER[b.level] - LEVEL_ORDER[a.level] ||
      b.score - a.score ||
      Number(a.online) - Number(b.online) ||
      a.hostname.localeCompare(b.hostname, "es"),
  );
}

export default function HostsPage() {
  const poll = usePolling("hosts", () => api.hosts());
  const [text, setText] = useState("");
  const [level, setLevel] = useState<"" | Level>("");
  const [offlineOnly, setOfflineOnly] = useState(false);

  const hosts = poll.data?.hosts;
  const filtered = useMemo(() => {
    if (!hosts) return [];
    const q = text.trim().toLowerCase();
    return sortHosts(
      hosts.filter(
        (h) =>
          (!q || h.hostname.toLowerCase().includes(q)) &&
          (!level || h.level === level) &&
          (!offlineOnly || !h.online),
      ),
    );
  }, [hosts, text, level, offlineOnly]);

  const online = hosts?.filter((h) => h.online).length ?? 0;

  return (
    <>
      <PageHeader title="Hosts">
        {hosts && (
          <span className="muted">
            {hosts.length} hosts, {online} en línea
          </span>
        )}
      </PageHeader>
      <div className="filters" role="search">
        <label className="field-inline">
          <span>Buscar</span>
          <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Nombre del host" />
        </label>
        <label className="field-inline">
          <span>Nivel</span>
          <select value={level} onChange={(e) => setLevel(e.target.value as "" | Level)}>
            <option value="">Todos</option>
            {LEVELS.map((l) => (
              <option key={l} value={l}>
                {LEVEL_LABEL[l]}
              </option>
            ))}
          </select>
        </label>
        <label className="check">
          <input type="checkbox" checked={offlineOnly} onChange={(e) => setOfflineOnly(e.target.checked)} /> Solo sin
          contacto
        </label>
      </div>
      <PollStatus
        loading={poll.loading}
        error={poll.error}
        stale={poll.stale}
        hasData={!!hosts}
        updatedAt={poll.updatedAt}
        onRetry={() => void poll.refresh()}
      />
      {hosts &&
        (hosts.length === 0 ? (
          <Empty>No hay hosts enrolados todavía.</Empty>
        ) : filtered.length === 0 ? (
          <Empty>Ningún host coincide con el filtro.</Empty>
        ) : (
          <HostTable hosts={filtered} />
        ))}
    </>
  );
}
