import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { DecisionItem, SignalItem } from "../Detections";
import { DECISION, INCIDENT_SHADOW, SIGNAL } from "@/test/fixtures";
import { AllowlistOffer } from "./AllowlistOffer";
import { ClassifyForm, IncidentResponse } from "./IncidentParts";

describe("detalle de incidente en sombra", () => {
  it("muestra lo que habría hecho el agente, sin acciones ejecutadas", () => {
    render(<IncidentResponse incident={INCIDENT_SHADOW} />);
    expect(screen.getByText("En sombra: lo que habría hecho el agente")).toBeInTheDocument();
    expect(screen.getByText("Modo sombra: no se ejecutó ninguna acción sobre el equipo.")).toBeInTheDocument();
    expect(screen.getByText("Habría aislado el equipo")).toBeInTheDocument();
    expect(screen.getByText("Habría terminado el proceso (PID 4242)")).toBeInTheDocument();
  });

  it("la decisión muestra niveles, score y aportes", () => {
    render(<DecisionItem d={DECISION} />);
    expect(screen.getByText("Crítico")).toBeInTheDocument();
    expect(screen.getByText("score 100")).toBeInTheDocument();
    expect(screen.getByText(/Canario modificado 1/)).toBeInTheDocument();
    expect(screen.getByText("Habría aislado el equipo")).toBeInTheDocument();
  });

  it("la señal muestra tipo, imagen, hash y firmante como texto", () => {
    render(<SignalItem s={{ ...SIGNAL, image: "<img src=x onerror=alert(1)>" }} />);
    expect(screen.getByText("Canario modificado")).toBeInTheDocument();
    expect(screen.getByText(/<img src=x onerror=alert\(1\)>/)).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getByText("Proveedor SA")).toBeInTheDocument();
  });
});

describe("clasificación", () => {
  it("marca falso positivo con nota", async () => {
    const onSubmit = vi.fn(async () => {});
    render(<ClassifyForm status="open" onSubmit={onSubmit} />);
    await userEvent.click(screen.getByLabelText("Falso positivo"));
    await userEvent.type(screen.getByLabelText("Nota"), "Era el backup");
    await userEvent.click(screen.getByRole("button", { name: "Marcar como falso positivo" }));
    expect(onSubmit).toHaveBeenCalledWith({ status: "false_positive", note: "Era el backup" });
  });

  it("un incidente cerrado se puede reabrir", async () => {
    const onSubmit = vi.fn(async () => {});
    render(<ClassifyForm status="resolved" onSubmit={onSubmit} />);
    await userEvent.click(screen.getByRole("button", { name: "Reabrir el incidente" }));
    expect(onSubmit).toHaveBeenCalledWith({ status: "open" });
  });

  it("tras un falso positivo, el owner puede agregar el hash a la allowlist", async () => {
    const onAdd = vi.fn(async () => {});
    render(<AllowlistOffer signals={[SIGNAL]} incidentTitle="Canario" canAdd onAdd={onAdd} />);
    const buttons = screen.getAllByRole("button", { name: "Agregar a allowlist" });
    await userEvent.click(buttons[0]!);
    await userEvent.click(screen.getByRole("button", { name: "Agregar a la allowlist" }));
    expect(onAdd).toHaveBeenCalledWith(
      expect.objectContaining({ kind: "sha256", sha256: "a".repeat(64), reason: "Falso positivo: Canario" }),
    );
    expect(await screen.findByText("Agregado")).toBeInTheDocument();
  });

  it("un analyst ve los datos pero no el botón", () => {
    render(<AllowlistOffer signals={[SIGNAL]} incidentTitle="Canario" canAdd={false} onAdd={vi.fn()} />);
    expect(screen.queryByRole("button", { name: "Agregar a allowlist" })).not.toBeInTheDocument();
    expect(screen.getByText(/Solo un owner puede agregar/)).toBeInTheDocument();
    expect(screen.getByText(`SHA-256 ${"a".repeat(64)}`)).toBeInTheDocument();
  });
});
