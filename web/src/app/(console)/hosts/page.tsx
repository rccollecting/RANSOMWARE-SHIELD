"use client";

import type { Host, Level } from "@shield/contracts";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";
import { HostTable } from "@/components/hosts/HostTable";
import { Icon } from "@/components/Icon";
import { Empty, LiveIndicator, Loading, PageHeader, PollStatus } from "@/components/States";
import { api } from "@/lib/api";
import { LEVEL_LABEL } from "@/lib/format";
import { useCan } from "@/lib/session";
import { usePolling } from "@/lib/usePolling";

const LEVEL_ORDER: Record<Level, number> = { critical: 3, high: 2, medium: 1, none: 0 };
const LEVEL_DESC: Level[] = ["critical", "high", "medium", "none"];

type Filter = "" | Level | "offline";

function isFilter(v: string | null): v is Exclude<Filter, ""> {
  return v === "offline" || LEVEL_DESC.includes(v as Level);
}

function sortHosts(hosts: Host[]): Host[] {
  return hosts.slice().sort(
    (a, b) =>
      LEVEL_ORDER[b.level] - LEVEL_ORDER[a.level] ||
      b.score - a.score ||
      Number(a.online) - Number(b.online) ||
      a.hostname.localeCompare(b.hostname, "es"),
  );
}

function matches(h: Host, f: Filter): boolean {
  if (!f) return true;
  if (f === "offline") return !h.online;
  return h.level === f;
}

function Hosts() {
  const poll = usePolling("hosts", () => api.hosts());
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const canEnroll = useCan("manage_tokens");
  const [text, setText] = useState("");
  const raw = params.get("f");
  const filter: Filter = isFilter(raw) ? raw : "";

  function setFilter(f: Filter) {
    router.replace(f ? `${pathname}?f=${f}` : pathname, { scroll: false });
  }

  const hosts = poll.data?.hosts;
  const searched = useMemo(() => {
    const q = text.trim().toLowerCase();
    return (hosts ?? []).filter((h) => !q || h.hostname.toLowerCase().includes(q));
  }, [hosts, text]);
  const filtered = useMemo(() => sortHosts(searched.filter((h) => matches(h, filter))), [searched, filter]);

  const online = hosts?.filter((h) => h.online).length ?? 0;
  const chips: { value: Filter; label: string; dot?: string }[] = [
    { value: "", label: "Todos" },
    ...LEVEL_DESC.map((l) => ({ value: l, label: LEVEL_LABEL[l], dot: `bar-${l}` })),
    { value: "offline", label: "Sin contacto" },
  ];

  return (
    <>
      <PageHeader
        title="Hosts"
        description={
          hosts ? `${hosts.length} equipos con agente, ${online} en línea. Tocá un equipo para ver su detalle.` : undefined
        }
        actions={
          <>
            <LiveIndicator updatedAt={poll.updatedAt} stale={poll.stale} />
            {canEnroll && (
              <Link href="/tokens/" className="btn btn-primary">
                <Icon name="plus" size={18} />
                Agregar equipos
              </Link>
            )}
          </>
        }
      />
      <div className="toolbar" role="search">
        <label className="search">
          <Icon name="search" size={18} />
          <span className="sr-only">Buscar por nombre</span>
          <input type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder="Buscar por nombre" />
        </label>
        <div className="chips" role="group" aria-label="Filtrar">
          {chips.map((c) => (
            <button
              key={c.value || "all"}
              type="button"
              className="chip"
              aria-pressed={c.value === filter}
              onClick={() => setFilter(c.value)}
            >
              {c.dot && <span className={`legend-dot ${c.dot}`} aria-hidden="true" />}
              {c.label}
              <span className="chip-count">{searched.filter((h) => matches(h, c.value)).length}</span>
            </button>
          ))}
        </div>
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
          <Empty
            icon="hosts"
            action={
              canEnroll ? (
                <Link href="/tokens/" className="btn btn-primary">
                  Generar tokens de enrolamiento
                </Link>
              ) : undefined
            }
          >
            No hay equipos enrolados todavía. Instalá el agente con un token de enrolamiento.
          </Empty>
        ) : filtered.length === 0 ? (
          <Empty
            icon="search"
            action={
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setText("");
                  setFilter("");
                }}
              >
                Quitar filtros
              </button>
            }
          >
            Ningún equipo coincide con el filtro.
          </Empty>
        ) : (
          <HostTable hosts={filtered} />
        ))}
    </>
  );
}

export default function HostsPage() {
  return (
    <Suspense fallback={<Loading />}>
      <Hosts />
    </Suspense>
  );
}
