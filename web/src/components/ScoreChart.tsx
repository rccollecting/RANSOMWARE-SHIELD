"use client";

import type { Level } from "@shield/contracts";
import { useId, useMemo, useState, type PointerEvent } from "react";
import { LEVEL_LABEL, formatDateTime, formatDayTime, formatTime } from "@/lib/format";

export interface ScorePoint {
  ts: string;
  score: number;
  level: Level;
}

export interface Thresholds {
  medium: number;
  high: number;
  critical: number;
}

export const DEFAULT_THRESHOLDS: Thresholds = { medium: 40, high: 70, critical: 90 };

const W = 720;
const H = 240;
const PAD = { top: 12, right: 76, bottom: 28, left: 36 };
const PW = W - PAD.left - PAD.right;
const PH = H - PAD.top - PAD.bottom;

/**
 * Curva del score (0 a 100) en escalón: el agente emite decisiones solo cuando
 * cambia de nivel, así que entre dos puntos el score se mantiene.
 */
export function ScoreChart({
  points,
  from,
  to,
  thresholds = DEFAULT_THRESHOLDS,
}: {
  points: ScorePoint[];
  from: Date;
  to: Date;
  thresholds?: Thresholds;
}) {
  const titleId = useId();
  const [hover, setHover] = useState<number | null>(null);

  const sorted = useMemo(
    () =>
      points
        .filter((p) => !Number.isNaN(new Date(p.ts).getTime()))
        .slice()
        .sort((a, b) => new Date(a.ts).getTime() - new Date(b.ts).getTime()),
    [points],
  );

  const t0 = from.getTime();
  const t1 = Math.max(to.getTime(), t0 + 1);
  const x = (t: number) => PAD.left + ((Math.min(Math.max(t, t0), t1) - t0) / (t1 - t0)) * PW;
  const y = (s: number) => PAD.top + PH - (Math.min(Math.max(s, 0), 100) / 100) * PH;

  const path = useMemo(() => {
    if (sorted.length === 0) return "";
    let d = "";
    sorted.forEach((p, i) => {
      const px = x(new Date(p.ts).getTime());
      const py = y(p.score);
      if (i === 0) d += `M${px.toFixed(1)} ${py.toFixed(1)}`;
      else d += `H${px.toFixed(1)}V${py.toFixed(1)}`;
    });
    const last = sorted[sorted.length - 1];
    if (last) d += `H${x(t1).toFixed(1)}`;
    return d;
    // x e y dependen solo de t0/t1
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sorted, t0, t1]);

  const ticks = useMemo(() => {
    const n = 5;
    const spanH = (t1 - t0) / 3_600_000;
    return Array.from({ length: n }, (_, i) => {
      const t = t0 + ((t1 - t0) * i) / (n - 1);
      return { t, label: spanH > 24 ? formatDayTime(new Date(t)) : formatTime(new Date(t)) };
    });
  }, [t0, t1]);

  const max = sorted.reduce((m, p) => Math.max(m, p.score), 0);
  const last = sorted[sorted.length - 1];
  const summary =
    sorted.length === 0
      ? "Sin decisiones en el período."
      : `Score máximo ${max}, último ${last?.score ?? 0} (${last ? LEVEL_LABEL[last.level] : ""}).`;

  function onMove(e: PointerEvent<SVGRectElement>) {
    if (sorted.length === 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const px = PAD.left + ((e.clientX - rect.left) / rect.width) * PW;
    let best = 0;
    let bestD = Infinity;
    sorted.forEach((p, i) => {
      const d = Math.abs(x(new Date(p.ts).getTime()) - px);
      if (d < bestD) {
        bestD = d;
        best = i;
      }
    });
    setHover(best);
  }

  const hovered = hover !== null ? sorted[hover] : undefined;
  const thresholdLines: { key: string; value: number; label: string }[] = [
    { key: "medium", value: thresholds.medium, label: `Medio ${thresholds.medium}` },
    { key: "high", value: thresholds.high, label: `Alto ${thresholds.high}` },
    { key: "critical", value: thresholds.critical, label: `Crítico ${thresholds.critical}` },
  ];

  return (
    <figure className="chart">
      <div className="chart-scroll">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-labelledby={titleId}
        className="chart-svg"
        preserveAspectRatio="xMidYMid meet"
      >
        <title id={titleId}>{`Curva del score de riesgo. ${summary}`}</title>
        {/* Grilla y eje Y recesivos */}
        {[0, 25, 50, 75, 100].map((v) => (
          <g key={v}>
            <line x1={PAD.left} x2={PAD.left + PW} y1={y(v)} y2={y(v)} className="chart-grid" />
            <text x={PAD.left - 6} y={y(v)} className="chart-axis" textAnchor="end" dominantBaseline="middle">
              {v}
            </text>
          </g>
        ))}
        {/* Umbrales de nivel, rotulados a la derecha */}
        {thresholdLines.map((th) => (
          <g key={th.key}>
            <line
              x1={PAD.left}
              x2={PAD.left + PW}
              y1={y(th.value)}
              y2={y(th.value)}
              className={`chart-threshold threshold-${th.key}`}
            />
            <text x={PAD.left + PW + 6} y={y(th.value)} className="chart-axis" dominantBaseline="middle">
              {th.label}
            </text>
          </g>
        ))}
        {ticks.map((tk, i) => (
          <text
            key={tk.t}
            x={x(tk.t)}
            y={H - 8}
            className="chart-axis"
            textAnchor={i === 0 ? "start" : i === ticks.length - 1 ? "end" : "middle"}
          >
            {tk.label}
          </text>
        ))}
        {path && <path d={path} className="chart-line" />}
        {sorted.map((p, i) => (
          <circle
            key={`${p.ts}-${i}`}
            cx={x(new Date(p.ts).getTime())}
            cy={y(p.score)}
            r={hover === i ? 6 : 4.5}
            className={`chart-dot dot-${p.level}`}
          />
        ))}
        {hovered && (
          <g className="chart-tooltip" pointerEvents="none">
            <line
              x1={x(new Date(hovered.ts).getTime())}
              x2={x(new Date(hovered.ts).getTime())}
              y1={PAD.top}
              y2={PAD.top + PH}
              className="chart-crosshair"
            />
            <TooltipBox
              x={x(new Date(hovered.ts).getTime())}
              y={y(hovered.score)}
              lines={[`Score ${hovered.score} · ${LEVEL_LABEL[hovered.level]}`, formatDateTime(hovered.ts)]}
            />
          </g>
        )}
        <rect
          x={PAD.left}
          y={PAD.top}
          width={PW}
          height={PH}
          fill="transparent"
          onPointerMove={onMove}
          onPointerDown={onMove}
          onPointerLeave={() => setHover(null)}
        />
      </svg>
      </div>
      <figcaption className="muted small">{summary}</figcaption>
    </figure>
  );
}

function TooltipBox({ x, y, lines }: { x: number; y: number; lines: string[] }) {
  const w = 178;
  const h = 16 * lines.length + 10;
  const left = x + 10 + w > PAD.left + PW ? x - 10 - w : x + 10;
  const top = Math.max(PAD.top, Math.min(y - h / 2, PAD.top + PH - h));
  return (
    <g>
      <rect x={left} y={top} width={w} height={h} rx={4} className="chart-tooltip-box" />
      {lines.map((l, i) => (
        <text key={i} x={left + 8} y={top + 18 + i * 16} className="chart-tooltip-text">
          {l}
        </text>
      ))}
    </g>
  );
}
