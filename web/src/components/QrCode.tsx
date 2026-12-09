"use client";

import qrcode from "qrcode-generator";
import { useMemo } from "react";

const QUIET = 4;

/**
 * QR generado en el navegador (qrcode-generator, MIT). El valor (otpauth://,
 * con el secreto TOTP) nunca sale de esta página: no hay servicios externos.
 */
export function QrCode({ value, size = 220, label }: { value: string; size?: number; label: string }) {
  const { n, d } = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(value);
    qr.make();
    const count = qr.getModuleCount();
    let path = "";
    for (let r = 0; r < count; r++) {
      for (let c = 0; c < count; c++) {
        if (qr.isDark(r, c)) path += `M${c + QUIET} ${r + QUIET}h1v1h-1z`;
      }
    }
    return { n: count + QUIET * 2, d: path };
  }, [value]);

  return (
    <svg
      className="qr"
      width={size}
      height={size}
      viewBox={`0 0 ${n} ${n}`}
      role="img"
      aria-label={label}
      shapeRendering="crispEdges"
    >
      <rect width={n} height={n} fill="#ffffff" />
      <path d={d} fill="#000000" />
    </svg>
  );
}
