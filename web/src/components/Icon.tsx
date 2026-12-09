// Íconos de línea propios (24×24, trazo 2), sin dependencias. Siempre
// decorativos: el texto de al lado da el significado.

const PATHS = {
  home: ["M3 10.5 12 3l9 7.5", "M5 9v11a1 1 0 0 0 1 1h4v-6h4v6h4a1 1 0 0 0 1-1V9"],
  hosts: ["M4 4h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1z", "M8 20h8", "M12 16v4"],
  incidents: ["M10.3 3.9 2.4 17.6A2 2 0 0 0 4.1 20.6h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z", "M12 9v4", "M12 17h.01"],
  alerts: ["M6 8a6 6 0 1 1 12 0c0 7 3 9 3 9H3s3-2 3-9", "M10.3 21a2 2 0 0 0 3.4 0"],
  allowlist: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "m8.5 12 2.5 2.5 4.5-5"],
  policy: ["M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8z", "M14 3v5h5", "M9 13h6", "M9 17h6"],
  tokens: ["M7.5 19a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z", "m10 13 8-8", "m15 8 2.5 2.5", "m18 5 2 2"],
  users: ["M9 11.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z", "M2.5 20a6.5 6.5 0 0 1 13 0", "M16 4.6a3.5 3.5 0 0 1 0 6.8", "M18 14.2a6.5 6.5 0 0 1 3.5 5.8"],
  audit: ["M9 3h6v4H9z", "M7 5H6a1 1 0 0 0-1 1v14a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V6a1 1 0 0 0-1-1h-1", "M9 12h6", "M9 16h4"],
  tenants: ["M4 21V5a1 1 0 0 1 1-1h9a1 1 0 0 1 1 1v16", "M15 9h4a1 1 0 0 1 1 1v11", "M3 21h18", "M8 8h3", "M8 12h3", "M8 16h3"],
  shield: ["M12 3 20 6v6c0 5-3.5 8.2-8 9-4.5-.8-8-4-8-9V6z", "m8.5 12 2.5 2.5 4.5-5"],
  menu: ["M4 6h16", "M4 12h16", "M4 18h16"],
  close: ["M6 6l12 12", "M18 6 6 18"],
  logout: ["M15 4h3a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-3", "m10 17 5-5-5-5", "M15 12H3"],
  search: ["M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14z", "m20 20-4-4"],
  back: ["m15 6-6 6 6 6"],
  chevron: ["m9 6 6 6-6 6"],
  more: ["M5 12h.01", "M12 12h.01", "M19 12h.01"],
  check: ["M5 12.5 10 17.5 20 7"],
  info: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "M12 11v5", "M12 8h.01"],
  error: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "m15 9-6 6", "m9 9 6 6"],
  offline: ["M2 2l20 20", "M8.5 16.5a5 5 0 0 1 7 0", "M5 12.9a10 10 0 0 1 5.2-2.7", "M2 8.8a15 15 0 0 1 4.2-2.7", "M10.7 5.1A15 15 0 0 1 22 8.8", "M16.9 10.6a10 10 0 0 1 2.1 1.3", "M12 20h.01"],
  plus: ["M12 5v14", "M5 12h14"],
  download: ["M12 4v11", "m7 10 5 5 5-5", "M5 20h14"],
  sensor: ["M12 12h.01", "M8.5 8.5a5 5 0 0 0 0 7", "M15.5 15.5a5 5 0 0 0 0-7", "M5.6 5.6a9 9 0 0 0 0 12.8", "M18.4 18.4a9 9 0 0 0 0-12.8"],
  clock: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z", "M12 7v5l3 2"],
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 20, className }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg
      className={className ? `icon ${className}` : "icon"}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      {PATHS[name].map((d) => (
        <path key={d} d={d} />
      ))}
    </svg>
  );
}
