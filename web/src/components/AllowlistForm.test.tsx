import type { AllowlistEntry } from "@shield/contracts";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { candidatesFromSignals, validateDraft, EMPTY_DRAFT } from "@/lib/allowlist";
import { SIGNAL } from "@/test/fixtures";
import { AllowlistForm } from "./AllowlistForm";
import { TotpCancelled } from "./TotpProvider";

describe("formulario de allowlist", () => {
  it("rechaza un SHA-256 inválido sin llamar al server", async () => {
    const onSubmit = vi.fn(async () => {});
    render(<AllowlistForm onSubmit={onSubmit} />);
    await userEvent.type(screen.getByLabelText("SHA-256 de la imagen"), "abc123");
    await userEvent.type(screen.getByLabelText("Motivo"), "backup nocturno");
    await userEvent.click(screen.getByRole("button", { name: "Agregar a la allowlist" }));
    expect(screen.getByText(/64 caracteres hexadecimales/)).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("con firmante exige la ruta y no acepta comodines", async () => {
    const onSubmit = vi.fn(async () => {});
    render(<AllowlistForm onSubmit={onSubmit} />);
    await userEvent.click(screen.getByLabelText(/Firmante verificado \+ ruta/));
    await userEvent.type(screen.getByLabelText(/Firmante \(Authenticode/), "*");
    await userEvent.type(screen.getByLabelText("Motivo"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Agregar a la allowlist" }));
    expect(screen.getByText(/sin comodines/)).toBeInTheDocument();
    expect(screen.getByText("Con firmante, la ruta es obligatoria.")).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("manda la entrada del contrato con el hash normalizado", async () => {
    const onSubmit = vi.fn<(e: AllowlistEntry) => Promise<void>>(async () => {});
    render(<AllowlistForm onSubmit={onSubmit} />);
    await userEvent.type(screen.getByLabelText("SHA-256 de la imagen"), "AB".repeat(32));
    await userEvent.type(screen.getByLabelText("Motivo"), "  agente de backup  ");
    await userEvent.click(screen.getByRole("button", { name: "Agregar a la allowlist" }));
    expect(onSubmit).toHaveBeenCalledTimes(1);
    const entry = onSubmit.mock.calls[0]?.[0];
    expect(entry).toMatchObject({ kind: "sha256", sha256: "ab".repeat(32), reason: "agente de backup" });
    expect(entry?.id).toBeTruthy();
    expect(entry).not.toHaveProperty("signer");
  });

  it("firmante + ruta arma la entrada sin hash", async () => {
    const onSubmit = vi.fn<(e: AllowlistEntry) => Promise<void>>(async () => {});
    render(<AllowlistForm onSubmit={onSubmit} />);
    await userEvent.click(screen.getByLabelText(/Firmante verificado \+ ruta/));
    await userEvent.type(screen.getByLabelText(/Firmante \(Authenticode/), "Veeam Software Group GmbH");
    await userEvent.type(screen.getByLabelText(/Ruta de la imagen/), "C:\\Program Files\\Veeam\\");
    await userEvent.type(screen.getByLabelText("Motivo"), "backup");
    await userEvent.click(screen.getByRole("button", { name: "Agregar a la allowlist" }));
    expect(onSubmit.mock.calls[0]?.[0]).toMatchObject({
      kind: "signer",
      signer: "Veeam Software Group GmbH",
      path_prefix: "C:\\Program Files\\Veeam\\",
    });
    expect(onSubmit.mock.calls[0]?.[0]).not.toHaveProperty("sha256");
  });

  it("muestra las violaciones de policyguard que devuelve un 422", async () => {
    const onSubmit = vi.fn(async () => {
      throw new ApiError(422, "guardrail_violation", "La política viola los límites del agente.", [
        { rule: "allowlist_user_path", field: "allowlist[3].path_prefix", message: "Ruta en %TEMP% sin hash" },
      ]);
    });
    render(<AllowlistForm onSubmit={onSubmit} />);
    await userEvent.type(screen.getByLabelText("SHA-256 de la imagen"), "c".repeat(64));
    await userEvent.type(screen.getByLabelText("Motivo"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Agregar a la allowlist" }));
    expect(await screen.findByText("La política viola los límites del agente.")).toBeInTheDocument();
    expect(screen.getByText("Ruta en %TEMP% sin hash")).toBeInTheDocument();
    expect(screen.getByText("allowlist_user_path")).toBeInTheDocument();
  });

  it("si se cancela el TOTP no muestra error", async () => {
    const onSubmit = vi.fn(async () => {
      throw new TotpCancelled();
    });
    render(<AllowlistForm onSubmit={onSubmit} />);
    await userEvent.type(screen.getByLabelText("SHA-256 de la imagen"), "d".repeat(64));
    await userEvent.type(screen.getByLabelText("Motivo"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Agregar a la allowlist" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("reglas de allowlist", () => {
  it("el motivo es obligatorio y el vencimiento debe ser futuro", () => {
    const errs = validateDraft(
      { ...EMPTY_DRAFT, sha256: "e".repeat(64), expires_at: "2020-01-01T00:00" },
      new Date("2026-12-09T00:00:00Z"),
    );
    expect(errs.reason).toBeDefined();
    expect(errs.expires_at).toBeDefined();
    expect(errs.sha256).toBeUndefined();
  });

  it("de un falso positivo ofrece el SHA-256 y el firmante + ruta de la señal", () => {
    const c = candidatesFromSignals([SIGNAL, SIGNAL], "Falso positivo");
    expect(c).toHaveLength(2);
    expect(c[0]?.draft).toMatchObject({ kind: "sha256", sha256: "a".repeat(64) });
    expect(c[1]?.draft).toMatchObject({ kind: "signer", signer: "Proveedor SA", path_prefix: SIGNAL.image });
  });
});
