# 0001: Ajustes de implementación de la Entrega 1

Fecha: 2026-12-09. Estado: aplicado en la implementación inicial de E1. Requiere revisión del CISO.

El diseño (`openspec/changes/mvp-detect-and-isolate/design.md`) se respeta en todo lo que afecta la detección, el score, la política firmada, los guardrails, RLS y la seguridad del producto. Estos son los puntos donde la implementación se aparta, con el motivo y cómo volver al diseño original.

## 1. Canal del agente: HTTPS + mTLS en lugar de NATS JetStream (ADR 04, 14)

- **Qué se hizo**: el agente habla con `https://agents.<dominio>/v1/agent/*` con su certificado de cliente. Caddy termina el mTLS (exige un certificado emitido por la CA de agentes) y reenvía el certificado a `shieldd` en un header interno. `shieldd` vuelve a verificar la cadena y saca tenant y agente del SAN URI. El listener de agentes de `shieldd` solo escucha en la red interna.
- **Por qué**: Postgres ya era la fuente de verdad y los comandos ya eran por pull (ADR 14). El outbox local (bbolt) da los reintentos y el servidor deduplica por id de evento, que es lo que daba la ventana de duplicados de JetStream. Quita una pieza (NATS, operador, cuentas, JWT) del primer piloto y se puede probar completo en Windows Server.
- **Costo**: sin "nudge". Un comando o una política nueva llega en el próximo heartbeat (15 s por defecto), dentro del presupuesto de 60 s del kill switch. En E1 no hay comandos.
- **Cómo volver**: el canal está detrás de un puerto (`EventSink` y el cliente de transporte). Un adaptador NATS se suma sin tocar dominio ni app.

## 2. Ingest dentro de la API

- `shieldd api` recibe los lotes de eventos y los escribe en Postgres en la misma transacción que deduplica. Sin NATS no hace falta un proceso `ingest` aparte. `shieldd worker` sigue separado (hosts mudos, particiones, limpieza). `shieldd all` corre los dos en un solo proceso para servidores chicos.

## 3. Web como exportación estática de Next.js

- La consola es Next.js (App Router, TypeScript) con `output: "export"`. Caddy sirve los archivos estáticos y `/api/*` va a `shieldd`. Mismo origen, cookie `__Host-`, CSRF y TOTP como en el diseño. Next.js nunca tocó Postgres; ahora además no hay proceso Node en producción.

## 4. Despliegue también en Windows Server

- Además de `docker compose` en Linux (diseño), se soporta el plano de control nativo en Windows Server 2022: PostgreSQL, `shieldd` y Caddy como servicios de Windows. Guía: `docs/runbooks/deploy-windows.md`.

## 5. Instalador del agente

- E1 se instala con `install-agent.ps1` + `shield-agent install`. El MSI con WiX (tarea 1.33) queda pendiente y es requisito antes de distribuir por GPO o Intune.

## 5b. Despliegue en Windows: carpetas del servidor separadas y tokens por CLI

- El plano de control en Windows vive en `C:\Program Files\RansomwareShieldServer\` y `C:\ProgramData\RansomwareShieldServer\`, **no** dentro de las carpetas del agente. `shield-agent uninstall` borra `C:\ProgramData\RansomwareShield\` completa: con carpetas anidadas, desinstalar el agente del servidor habría borrado la base.
- `shieldd enroll-token create --tenant <nombre>` genera tokens desde el servidor sin la consola (auditado con actor `cli`, sin TOTP: quien lo corre ya tiene la master key y la base). Sirve para enrolar el propio servidor y para despliegues masivos.

## 6. Hallazgos de calibración (trazas sintéticas)

Con la fórmula exacta de §4.3 (decaimiento + noisy-OR con topes):

- "Hash del feed + cualquier comportamiento = Critical" (§4.3) no se cumple siempre: hash (0.765) + escritura masiva (0.48) da 88, High. Hace falta un segundo comportamiento o un tope de `intel_hash_match` más alto. Afecta a E2 (el feed es E2): revisar antes de habilitarlo.
- `vssadmin delete shadows /oldest` de un administrador suma el comando y la caída del conteo de shadow copies (el mismo hecho visto por dos sensores) = 87, a 3 puntos de Critical. Candidato a allowlist por firmante + ruta de la herramienta de mantenimiento, o a deduplicar esas dos señales.
- Ráfaga de extensión + escritura masiva sostenida llega a Critical. Vigilar en el piloto renombres de OneDrive, compilaciones y extracciones de 7-Zip.

Los valores reales salen del piloto en sombra (`docs/runbooks/pilot.md`).

## Pendiente de E1 respecto de `tasks.md`

- MSI firmado y release con SBOM (1.33, 1.33b).
- Laboratorio Hyper-V con checkpoints y medición de p95, CPU y RAM (1.36, criterio del proposal).
- Prueba cronometrada de "servidor en < 30 min" en un Linux limpio.
