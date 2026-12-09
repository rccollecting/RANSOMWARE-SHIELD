import { describe, expect, it } from "vitest";
import { can, navFor } from "./roles";

const labels = (role: Parameters<typeof navFor>[0]) => navFor(role).map((i) => i.label);

describe("guardas de rol", () => {
  it("viewer solo ve las secciones de lectura", () => {
    expect(labels("viewer")).toEqual(["Inicio", "Hosts", "Incidentes", "Alertas", "Allowlist", "Política"]);
    expect(can("viewer", "comment")).toBe(false);
    expect(can("viewer", "classify_incident")).toBe(false);
    expect(can("viewer", "edit_protected")).toBe(false);
    expect(can("viewer", "ack_alert")).toBe(false);
  });

  it("analyst y approver clasifican y comentan, pero no tocan allowlist, protegido ni política", () => {
    for (const role of ["analyst", "approver"] as const) {
      expect(can(role, "classify_incident")).toBe(true);
      expect(can(role, "comment")).toBe(true);
      expect(can(role, "manage_allowlist")).toBe(false);
      expect(can(role, "edit_protected")).toBe(false);
      expect(can(role, "edit_policy")).toBe(false);
      expect(labels(role)).not.toContain("Usuarios");
    }
  });

  it("owner administra su tenant pero no ve Tenants", () => {
    expect(labels("owner")).toEqual([
      "Inicio",
      "Hosts",
      "Incidentes",
      "Alertas",
      "Allowlist",
      "Política",
      "Tokens de enrolamiento",
      "Usuarios",
      "Auditoría",
    ]);
    expect(can("owner", "edit_protected")).toBe(true);
    expect(can("owner", "manage_allowlist")).toBe(true);
    expect(can("owner", "manage_tenants")).toBe(false);
  });

  it("platform_admin ve además Tenants", () => {
    expect(labels("platform_admin")).toContain("Tenants");
    expect(can("platform_admin", "manage_tenants")).toBe(true);
  });

  it("sin sesión no puede nada", () => {
    expect(can(null, "view")).toBe(false);
    expect(navFor(undefined)).toEqual([]);
  });
});
