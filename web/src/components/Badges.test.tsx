import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ConnectionStatus, LevelBadge } from "./Badges";
import { formatDateTime, formatDayTime } from "@/lib/format";

describe("render de nivel", () => {
  it.each([
    ["none", "Normal"],
    ["medium", "Medio"],
    ["high", "Alto"],
    ["critical", "Crítico"],
  ] as const)("%s se muestra como «%s» con su clase de color", (level, label) => {
    render(<LevelBadge level={level} />);
    const el = screen.getByText(label);
    expect(el).toHaveClass("badge", `level-${level}`);
    expect(el).toHaveAttribute("data-level", level);
  });
});

describe("estado de conexión", () => {
  it("un host sin contacto muestra la hora del último heartbeat", () => {
    const last = "2026-12-09T09:15:30Z";
    render(<ConnectionStatus online={false} lastSeen={last} />);
    expect(screen.getByText(/Sin contacto/)).toBeInTheDocument();
    // Día y hora a la vista; la fecha completa queda en el title.
    const time = screen.getByText(formatDayTime(last));
    expect(time).toHaveAttribute("datetime", last);
    expect(time.getAttribute("title")).toContain(formatDateTime(last));
  });
});
