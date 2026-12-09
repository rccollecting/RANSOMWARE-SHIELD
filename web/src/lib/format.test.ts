import { describe, expect, it } from "vitest";
import { describeAction } from "./format";

describe("describeAction", () => {
  it("en sombra no repite 'habría hecho' que ya manda el agente", () => {
    expect(
      describeAction({
        kind: "kill_process",
        would_have: true,
        target_pid: 536,
        reason: "habría hecho: matar el árbol del PID 536 (C:\\Windows\\System32\\cmd.exe)",
      }),
    ).toBe("Habría terminado el proceso (PID 536): matar el árbol del PID 536 (C:\\Windows\\System32\\cmd.exe)");
  });

  it("sin motivo muestra solo el rótulo", () => {
    expect(describeAction({ kind: "isolate_full", would_have: true })).toBe("Habría aislado el equipo");
    expect(describeAction({ kind: "cut_smb", would_have: false, reason: "habría hecho:" })).toBe("Cortó el SMB saliente");
  });
});
