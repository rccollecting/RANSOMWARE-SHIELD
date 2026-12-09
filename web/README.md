# web: consola de Ransomware Shield (Entrega 1)

Next.js (App Router, TypeScript estricto) exportado como sitio estático (`output: "export"`). En producción Caddy sirve `web/out/` y manda `/api/*` a `shieldd` en el mismo origen (ADR `docs/decisions/0001-implementacion-e1.md`, punto 3). No hay proceso Node en producción ni rutas dinámicas: los detalles usan query params (`/hosts/detail/?id=…`, `/incidents/detail/?id=…`).

## Comandos (desde la raíz del repo)

```powershell
pnpm install
pnpm --filter web dev        # http://localhost:3000, /api/* va a http://localhost:8080
pnpm --filter web build      # exporta a web/out/
pnpm --filter web typecheck  # tsc --noEmit
pnpm --filter web lint       # tsc + ESLint (eslint-config-next)
pnpm --filter web test       # Vitest + Testing Library
```

- En `next dev` los rewrites de `/api/:path*` solo existen con `NODE_ENV=development`. Otro backend: `$env:SHIELD_DEV_API = "http://127.0.0.1:9090"`.
- La cookie de sesión es `__Host-` y `Secure`: contra `http://localhost` el navegador la acepta, pero si `shieldd` la emite con `Domain` o el login no persiste, probá detrás de Caddy con HTTPS.
- Telemetría de Next: `$env:NEXT_TELEMETRY_DISABLED = "1"`.

## Cómo está armada

- `src/lib/api.ts`: cliente tipado con los tipos de `@shield/contracts` (generados del OpenAPI). `credentials: "same-origin"`, `X-CSRF-Token` en toda mutación con sesión (sale de `/auth/me`; si el server responde `csrf`, lo renueva y reintenta una vez), `X-TOTP-Code` en las mutaciones sensibles del contrato. Un `401` de sesión lleva a `/login`; `totp_required`/`totp_invalid` vuelven a pedir el código.
- `src/components/TotpProvider.tsx`: modal reutilizable de re-autenticación: `await runWithTotp({title}, (code) => api.algo(…, code))`.
- `src/lib/roles.ts`: guardas de rol de la UI (solo ocultan controles; decide la API).
- `src/lib/usePolling.ts`: refresco cada 5 s y aviso "Datos desactualizados" si se corta la conexión.
- `src/app/(console)/…`: páginas con el marco y la navegación; `src/app/login/…`: login, TOTP y enrolamiento (QR generado en el navegador con `qrcode-generator`, MIT).
- Nunca `dangerouslySetInnerHTML` (ESLint lo prohíbe): todo lo que viene del agente se renderiza como texto.
