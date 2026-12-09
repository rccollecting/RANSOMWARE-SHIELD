import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { TotpProvider, isCancelled, useTotp } from "./TotpProvider";

function Harness({ action }: { action: (code: string) => Promise<string> }) {
  const run = useTotp();
  const [result, setResult] = useState("");
  return (
    <>
      <button
        type="button"
        onClick={() =>
          run({ title: "Marcar DC-01 como protegido" }, action)
            .then((r) => setResult(`ok:${r}`))
            .catch((e: unknown) => setResult(isCancelled(e) ? "cancelado" : `error:${(e as Error).message}`))
        }
      >
        Acción sensible
      </button>
      <output>{result}</output>
    </>
  );
}

function setup(action: (code: string) => Promise<string>) {
  render(
    <TotpProvider>
      <Harness action={action} />
    </TotpProvider>,
  );
}

describe("modal de re-autenticación TOTP", () => {
  it("pide el código antes de ejecutar la acción y se la pasa", async () => {
    const action = vi.fn(async (code: string) => code);
    setup(action);
    await userEvent.click(screen.getByRole("button", { name: "Acción sensible" }));
    const dialog = screen.getByRole("dialog", { name: "Confirmá con tu código TOTP" });
    expect(dialog).toHaveTextContent("Marcar DC-01 como protegido");
    expect(action).not.toHaveBeenCalled();
    await userEvent.type(screen.getByLabelText("Código de 6 dígitos"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(await screen.findByText("ok:123456")).toBeInTheDocument();
    expect(action).toHaveBeenCalledWith("123456");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("si el server responde totp_invalid vuelve a pedir el código", async () => {
    let n = 0;
    const action = vi.fn(async (code: string) => {
      n++;
      if (n === 1) throw new ApiError(401, "totp_invalid", "El código no es válido.");
      return code;
    });
    setup(action);
    await userEvent.click(screen.getByRole("button", { name: "Acción sensible" }));
    await userEvent.type(screen.getByLabelText("Código de 6 dígitos"), "000000");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(await screen.findByText("El código no es válido.")).toBeInTheDocument();
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Código de 6 dígitos"), "654321");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(await screen.findByText("ok:654321")).toBeInTheDocument();
    expect(action).toHaveBeenCalledTimes(2);
  });

  it("no acepta menos de 6 dígitos", async () => {
    const action = vi.fn(async (code: string) => code);
    setup(action);
    await userEvent.click(screen.getByRole("button", { name: "Acción sensible" }));
    await userEvent.type(screen.getByLabelText("Código de 6 dígitos"), "12a3");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(screen.getByText(/6 dígitos de tu app/)).toBeInTheDocument();
    expect(action).not.toHaveBeenCalled();
  });

  it("cancelar no ejecuta la acción", async () => {
    const action = vi.fn(async (code: string) => code);
    setup(action);
    await userEvent.click(screen.getByRole("button", { name: "Acción sensible" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancelar" }));
    expect(await screen.findByText("cancelado")).toBeInTheDocument();
    expect(action).not.toHaveBeenCalled();
  });

  it("otro error cierra el modal y lo devuelve a quien llamó", async () => {
    const action = vi.fn(async () => {
      throw new ApiError(403, "forbidden", "No tenés permiso para hacer esto.");
    });
    setup(action);
    await userEvent.click(screen.getByRole("button", { name: "Acción sensible" }));
    await userEvent.type(screen.getByLabelText("Código de 6 dígitos"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(await screen.findByText("error:No tenés permiso para hacer esto.")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
