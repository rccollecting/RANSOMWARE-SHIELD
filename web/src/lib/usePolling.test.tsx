import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PollStatus } from "@/components/States";
import { ApiError } from "./api";
import { usePolling } from "./usePolling";

function View({ fetcher }: { fetcher: () => Promise<number> }) {
  const p = usePolling("contador", fetcher, 5000);
  return (
    <>
      <PollStatus
        loading={p.loading}
        error={p.error}
        stale={p.stale}
        hasData={p.data !== undefined}
        updatedAt={p.updatedAt}
        onRetry={() => void p.refresh()}
      />
      {p.data !== undefined && <p>valor {p.data}</p>}
    </>
  );
}

async function advance(ms: number) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

describe("refresco en vivo", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("refresca cada 5 s, avisa «datos desactualizados» si se corta y se recupera solo", async () => {
    let n = 0;
    const fetcher = vi.fn(async () => {
      n++;
      if (n === 2 || n === 3) throw new ApiError(0, "network", "No hay conexión con el servidor.");
      return n;
    });
    render(<View fetcher={fetcher} />);
    await advance(0);
    expect(screen.getByText("valor 1")).toBeInTheDocument();
    expect(screen.queryByText("Datos desactualizados.")).not.toBeInTheDocument();

    await advance(5000);
    expect(screen.getByText("Datos desactualizados.")).toBeInTheDocument();
    expect(screen.getByText("valor 1")).toBeInTheDocument();

    await advance(5000);
    expect(screen.getByText("Datos desactualizados.")).toBeInTheDocument();

    await advance(5000);
    expect(screen.queryByText("Datos desactualizados.")).not.toBeInTheDocument();
    expect(screen.getByText("valor 4")).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(4);
  });

  it("un 403 no se presenta como corte de conexión", async () => {
    const fetcher = vi.fn(async (): Promise<number> => {
      throw new ApiError(403, "forbidden", "No tenés permiso para hacer esto.");
    });
    render(<View fetcher={fetcher} />);
    await advance(0);
    expect(screen.getByText("No tenés permiso para hacer esto.")).toBeInTheDocument();
    expect(screen.queryByText("Datos desactualizados.")).not.toBeInTheDocument();
  });
});
