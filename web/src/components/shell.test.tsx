import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { GUARDRAIL_ALERT } from "@/test/fixtures";
import { Nav } from "./AppShell";
import { LoginForm } from "./auth/AuthForms";
import { GuardrailBannerView } from "./GuardrailBanner";
import { ToastProvider, useToast } from "./Toast";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => "/",
  useSearchParams: () => new URLSearchParams(),
}));

describe("textos en español", () => {
  it("la pantalla de login está en español", () => {
    render(<LoginForm expired />);
    expect(screen.getByRole("heading", { name: "Ingresar" })).toBeInTheDocument();
    expect(screen.getByLabelText("Email")).toBeInTheDocument();
    expect(screen.getByLabelText("Contraseña")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Continuar" })).toBeInTheDocument();
    expect(screen.getByText("Tu sesión venció o se cerró. Volvé a ingresar.")).toBeInTheDocument();
    expect(screen.getByText(/código de tu app autenticadora \(TOTP\)/)).toBeInTheDocument();
  });

  it("la navegación depende del rol y marca la sección actual", () => {
    const { rerender } = render(<Nav role="viewer" pathname="/hosts/" />);
    expect(screen.getByRole("link", { name: "Hosts" })).toHaveAttribute("aria-current", "page");
    expect(screen.queryByRole("link", { name: "Usuarios" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Tenants" })).not.toBeInTheDocument();
    rerender(<Nav role="platform_admin" pathname="/" />);
    expect(screen.getByRole("link", { name: "Tenants" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Inicio" })).toHaveAttribute("aria-current", "page");
  });

  it("el menú muestra los pendientes junto a Incidentes y Alertas, y nada si están en cero", () => {
    const { rerender } = render(<Nav role="viewer" pathname="/" counts={{ incidents: 3, alerts: 120 }} />);
    expect(screen.getByRole("link", { name: /^Incidentes\s*\(3 abiertos\)$/ })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^Alertas\s*\(120 sin reconocer\)$/ })).toHaveTextContent("99+");
    rerender(<Nav role="viewer" pathname="/" counts={{ incidents: 0, alerts: 0 }} />);
    expect(screen.getByRole("link", { name: "Incidentes" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Alertas" })).toBeInTheDocument();
  });

  it("el detalle de un host marca su sección en el menú", () => {
    render(<Nav role="owner" pathname="/hosts/detail/" />);
    expect(screen.getByRole("link", { name: "Hosts" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "Inicio" })).not.toHaveAttribute("aria-current");
  });
});

describe("avisos emergentes", () => {
  function Trigger() {
    const notify = useToast();
    return (
      <button type="button" onClick={() => notify("Comentario agregado.")}>
        Avisar
      </button>
    );
  }

  it("muestra el aviso en una región viva y se puede cerrar", async () => {
    render(
      <ToastProvider>
        <Trigger />
      </ToastProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Avisar" }));
    expect(screen.getByRole("status")).toHaveTextContent("Comentario agregado.");
    await userEvent.click(screen.getByRole("button", { name: "Cerrar aviso" }));
    expect(screen.queryByText("Comentario agregado.")).not.toBeInTheDocument();
  });

  it("fuera del provider no rompe", async () => {
    render(<Trigger />);
    await userEvent.click(screen.getByRole("button", { name: "Avisar" }));
    expect(screen.queryByText("Comentario agregado.")).not.toBeInTheDocument();
  });
});

describe("banner de guardrail", () => {
  it("un policy_rejected_guardrail muestra un banner de prioridad alta con la regla violada", () => {
    render(<GuardrailBannerView alerts={[GUARDRAIL_ALERT]} />);
    const banner = screen.getByRole("alert");
    expect(banner).toHaveTextContent("Prioridad alta");
    expect(banner).toHaveTextContent("Regla thresholds: High fuera de 60 a 85");
    expect(banner).toHaveTextContent("WS-CONTA-01");
  });

  it("no aparece si la alerta ya se reconoció o es de otro tipo", () => {
    render(
      <GuardrailBannerView
        alerts={[
          { ...GUARDRAIL_ALERT, acknowledged: true },
          { ...GUARDRAIL_ALERT, id: "x", kind: "heartbeat_lost" },
        ]}
      />,
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});
