import type { Host } from "@shield/contracts";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { beforeEach, describe, expect, it } from "vitest";
import { api, setCsrfToken } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { can } from "@/lib/roles";
import { HOST_OFFLINE, HOST_ONLINE } from "@/test/fixtures";
import { mockFetch } from "@/test/mockFetch";
import { TotpProvider, useTotp } from "../TotpProvider";
import { HostTable } from "./HostTable";
import { ProtectedControl } from "./ProtectedControl";

describe("lista de hosts", () => {
  it("muestra score, nivel, versión de política y canarios salteados", () => {
    render(<HostTable hosts={[HOST_ONLINE]} />);
    const row = screen.getByRole("row", { name: /WS-CONTA-01/ });
    expect(within(row).getByText("Alto")).toBeInTheDocument();
    expect(within(row).getByText("85")).toBeInTheDocument();
    expect(within(row).getByText(/v3 \/ v4/)).toBeInTheDocument();
    expect(within(row).getByText("pendiente")).toBeInTheDocument();
    expect(within(row).getByText("Documentos")).toBeInTheDocument();
    expect(within(row).getByText("En línea")).toBeInTheDocument();
    // Ruta estática con query param (no hay rutas dinámicas en la exportación).
    // La barra final la normaliza next/link según trailingSlash del build.
    expect(within(row).getByRole("link", { name: "WS-CONTA-01" }).getAttribute("href")).toMatch(
      new RegExp(`^/hosts/detail/?\\?id=${HOST_ONLINE.id}$`),
    );
  });

  it("un host sin contacto aparece «Sin contacto» con la hora del último heartbeat", () => {
    render(<HostTable hosts={[HOST_OFFLINE]} />);
    const row = screen.getByRole("row", { name: /DC-01/ });
    expect(within(row).getByText(/Sin contacto/)).toBeInTheDocument();
    expect(within(row).getByText(formatDateTime(HOST_OFFLINE.last_seen_at))).toBeInTheDocument();
    expect(within(row).getByText("Protegido")).toBeInTheDocument();
  });
});

function ProtectedHarness({ role, initial }: { role: "owner" | "viewer"; initial: Host }) {
  const run = useTotp();
  const [host, setHost] = useState(initial);
  return (
    <ProtectedControl
      host={host}
      canEdit={can(role, "edit_protected")}
      onChange={async (value) => {
        const updated = await run({ title: `Marcar ${host.hostname}` }, (code) =>
          api.setHostProtected(host.id, value, code),
        );
        setHost(updated);
      }}
    />
  );
}

describe("etiqueta protegido", () => {
  beforeEach(() => setCsrfToken("csrf-abc"));

  it("un viewer no ve el control para editarla", () => {
    render(
      <TotpProvider>
        <ProtectedHarness role="viewer" initial={HOST_ONLINE} />
      </TotpProvider>,
    );
    expect(screen.queryByRole("button", { name: /protegido/i })).not.toBeInTheDocument();
    expect(screen.getByText("Solo un owner puede cambiar esta etiqueta.")).toBeInTheDocument();
  });

  it("un owner la marca con TOTP y ve el cambio aplicado", async () => {
    const { calls } = mockFetch({
      [`PATCH /api/v1/hosts/${HOST_ONLINE.id}`]: (req) => ({
        body: { ...HOST_ONLINE, protected: (req.body as { protected: boolean }).protected },
      }),
    });
    render(
      <TotpProvider>
        <ProtectedHarness role="owner" initial={HOST_ONLINE} />
      </TotpProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Marcar como protegido" }));
    await userEvent.type(screen.getByLabelText("Código de 6 dígitos"), "123456");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(await screen.findByRole("button", { name: "Quitar la etiqueta protegido" })).toBeInTheDocument();
    expect(screen.getByText(/nunca se aísla en forma automática/)).toBeInTheDocument();
    expect(calls[0]?.headers["x-totp-code"]).toBe("123456");
    expect(calls[0]?.headers["x-csrf-token"]).toBe("csrf-abc");
  });

  it("sin TOTP válido no cambia nada y lo vuelve a pedir", async () => {
    mockFetch({
      [`PATCH /api/v1/hosts/${HOST_ONLINE.id}`]: {
        status: 401,
        body: { error: "El código TOTP no es válido.", code: "totp_invalid" },
      },
    });
    render(
      <TotpProvider>
        <ProtectedHarness role="owner" initial={HOST_ONLINE} />
      </TotpProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Marcar como protegido" }));
    await userEvent.type(screen.getByLabelText("Código de 6 dígitos"), "999999");
    await userEvent.click(screen.getByRole("button", { name: "Confirmar" }));
    expect(await screen.findByText("El código TOTP no es válido.")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancelar" }));
    expect(screen.getByRole("button", { name: "Marcar como protegido" })).toBeInTheDocument();
    expect(screen.getByText("Este host no está marcado como protegido.")).toBeInTheDocument();
  });
});
