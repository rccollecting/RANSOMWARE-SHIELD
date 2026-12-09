import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { QrCode } from "./QrCode";

describe("QR del enrolamiento TOTP", () => {
  it("se dibuja en el navegador como SVG propio, sin imágenes ni servicios externos", () => {
    const url = "otpauth://totp/Ransomware%20Shield:ana?secret=JBSWY3DPEHPK3PXP&issuer=Ransomware%20Shield";
    const { container } = render(<QrCode value={url} label="Código QR" />);
    const svg = screen.getByRole("img", { name: "Código QR" });
    expect(svg.tagName.toLowerCase()).toBe("svg");
    expect(container.querySelector("path")?.getAttribute("d")?.length ?? 0).toBeGreaterThan(100);
    expect(container.querySelector("img")).toBeNull();
    expect(container.outerHTML).not.toContain("http");
  });
});
