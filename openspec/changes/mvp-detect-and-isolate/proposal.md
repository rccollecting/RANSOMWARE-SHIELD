# Proposal: MVP detectar y aislar (`mvp-detect-and-isolate`)

**Decisión**: agente Windows propio (Go) que detecta comportamiento de ransomware y decide LOCALMENTE, más un plano de control self-hosted. Dos entregas: la Entrega 1 (solo modo sombra) se pilotea sola.

## Supuestos (todos confirmados por el CISO, 2026-12-08)

| # | Supuesto (default) | Si decidís otra cosa | Estado |
|---|---|---|---|
| S1 | Plano de control self-hosted en un servidor tuyo; diseño multi-tenant listo para SaaS | On-prem por cliente: instalador por cliente y revisar licencias. SaaS ya: alta disponibilidad y facturación entran | Confirmado por CISO: costo bajo para el piloto sin cerrar el camino a SaaS |
| S2 | Piloto con certificado interno/autofirmado; certificado real de firma antes de vender (fuera del MVP) | Comprarlo ya: menos fricción con Defender, costo antes del piloto | Confirmado por CISO, con agregado: comprar certificado OV/EV antes del primer cliente pago; las claves de firma nunca viven en máquinas de desarrollo |
| S3 | Activos `protegido` (DC, ERP, backup) nunca se aíslan solos. En Critical: contención parcial (matar proceso, cortar SMB saliente) + aprobación humana obligatoria para aislar | Auto-aislar con excepciones: más protección, más riesgo de parar el negocio | Confirmado por CISO: matar el proceso y cortar SMB frena la propagación sin parar el núcleo del negocio |
| S4 | High (70 a 89) sin aprobar en N min (default 10): escalar a contacto secundario; nunca auto-aislar solo por timeout | Auto-aislar tras timeout: menos daño si nadie responde, falsos positivos con impacto | Confirmado por CISO: un ataque real corrobora a Critical en segundos (canario o segundo tipo de señal); aislar por timeout solo convertiría ruido en cortes |
| S5 | A Claude solo van metadatos sanitizados (sin contenido ni credenciales), opt-in por tenant, flag apagado por defecto | Más datos: mejor narrativa, requiere cláusulas contractuales | Confirmado por CISO, con agregado: minimización de datos según la Ley 25.326 y un acuerdo de tratamiento de datos (DPA) con cada cliente |
| S6 | Piloto: menos de 100 equipos Windows 10/11 + Server 2016+, Defender presente y usado como señal | Otro EDR o más equipos: cambian integración, pruebas de conflicto y dimensionamiento | Confirmado por CISO: alcance chico y homogéneo para calibrar; Defender ya viene en Windows |

## Intent

Las PyMEs sin SOC 24/7 se enteran del ransomware con todo cifrado: el cifrado tarda minutos, la reacción humana horas. Hay que detectar en el endpoint y contener en segundos, sin depender de la nube ni de un LLM, con humano en el circuito donde el riesgo de negocio lo exige.

## Scope

| Entrega | Incluye |
|---|---|
| **1. Detectar en sombra** | Agente (servicio Go): canarios, ETW (telemetría de eventos de Windows), señales de sabotaje (VSS, bcdedit, servicios de backup), Defender como señal. Score local por host. Modo sombra (registra qué HABRÍA hecho). Enrolamiento: URL del servidor + token de un solo uso al instalar, mTLS, heartbeat. Servidor Go + NATS JetStream + Postgres con RLS (Row-Level Security) por tenant. Web Next.js mínima (hosts, score, incidentes, etiqueta `protegido`). Deploy: `docker compose`, `.env.example`, proxy TLS, guía |
| **2. Responder** | Aislamiento WFP (Windows Filtering Platform) escalonado y persistente; contención parcial (S3). Liberación firmada + break-glass offline. Kill switch. App Expo: push + aprobación con challenge firmado y biometría; escalamiento (S4). Auditoría inmutable. Reporte por plantilla inmediato + narrativa Claude opcional (S5). Feed comunitario mínimo: el servidor descarga a diario hashes de ransomware de abuse.ch y los distribuye a los agentes como una señal más del score. `FEED_ENABLED=false` por defecto; habilitarlo en un tenant pago exige ANTES una confirmación escrita de términos comerciales de abuse.ch/Spamhaus; la fuente va detrás de un puerto/adaptador para poder cambiarla |

**Fuera de alcance**: sensor de red Zeek/Suricata y colector de sitio (fase 2); minifiltro, PPL/ELAM; agentes Linux/macOS; otros feeds (MISP, SigmaHQ, YARA) y reglas propuestas por IA; integración firewall/switch; certificado comercial (es un gate antes de vender, no código); actualización remota del agente; cluster/HA; verificación activa de backups.

## Capabilities

### New Capabilities
- `endpoint-detection` (E1): canarios, ETW, sabotaje, Defender
- `risk-scoring` (E1): score, umbrales, allowlist, modo sombra
- `agent-enrollment` (E1): instalación, descubrimiento del servidor, mTLS, heartbeat, política
- `tenant-management` (E1): tenants, usuarios, roles, RLS
- `incident-management` (E1 base, E2 aprobación): ciclo de vida, `protegido`, auditoría
- `web-console` (E1/E2): vistas web
- `control-plane-deployment` (E1): compose, env, TLS, backup de Postgres
- `host-isolation` (E2): WFP, contención parcial, liberación, break-glass, kill switch
- `mobile-approval` (E2): push, challenge firmado, escalamiento
- `incident-reporting` (E2): plantilla + narrativa LLM opcional
- `threat-intel-feed` (E2): descarga diaria de hashes de abuse.ch, distribución versionada a los agentes, coincidencia de hash como señal
- `product-security` (E1 línea base; E2 los controles de la capacidad de respuesta: cuatro ojos, `mgmt_ips`, evidencia local, aviso fuera de banda, C3, C5; principio "cada control viaja con la capacidad que protege"): cuatro ojos (E2) para cambios que reducen protección, guardrails en el agente (límites numéricos en E1), sin auto-update remoto, secretos por archivo, consola restringible por red, CI seguro, `SECURITY.md` y runbook de compromiso, `ransim` solo para laboratorio. TOTP para todos los roles y bloqueo de login quedan en `tenant-management`; canarios fuera de carpetas sincronizadas, en `endpoint-detection`

### Modified Capabilities
None (greenfield).

## Approach

- Edge-first: el agente detecta y decide; el servidor agrega y muestra. Ni nube ni LLM en el camino caliente.
- Score: severidad x confianza, noisy-OR con decaimiento; canario tocado fuera de allowlist = 100.
- Política versionada empujada por el servidor y cacheada en el agente (rige sin red).
- Canal saliente mTLS; el permit WFP usa IPs del servidor resueltas antes de aislar.
- Contratos compartidos (OpenAPI + esquemas de eventos) generan tipos Go y TS.
- El producto es un objetivo: el servidor puede caer, así que los límites que más importan viven en el binario del agente, y reducir protección exige dos personas.

## Affected Areas

| Path | Impact | Qué |
|---|---|---|
| `agent/` | New | Servicio Windows: sensores, score, respuesta, canal |
| `server/` | New | API, ingesta NATS, workers, migraciones |
| `web/` | New | Next.js |
| `mobile/` | New | Expo (E2) |
| `contracts/` | New | OpenAPI + esquemas; `policyguard` (límites compartidos por agente y servidor) |
| `deploy/` | New | `docker-compose.yml`, `.env.example`, proxy, backup, secretos por archivo |
| `docs/` | New | Instalación, runbooks de piloto, rollback y compromiso de plataforma; modelo de amenazas |
| `tools/ransim/` | New | Simulador de laboratorio, módulo aparte, nunca en el instalador |
| `.github/` | New | CI con controles de seguridad, Dependabot, release con SBOM |
| `SECURITY.md` | New | Política de divulgación |

## Risks

| Riesgo | Prob. | Mitigación |
|---|---|---|
| Falso positivo aísla un activo crítico | Media | S3, allowlist, sombra, kill switch |
| Tamper con privilegios SYSTEM | Media | WFP persistente, watchdog, heartbeat perdido como señal |
| Archivos cifrados antes de aislar | Alta | Canarios + corte SMB primero; expectativa explícita con el cliente |
| Defender marca al agente autofirmado | Media | Prueba temprana en piloto, exclusiones, S2 |
| Tamaño y scope creep | Alta | Dos entregas, PRs encadenados |
| Plano de control comprometido apaga la protección o aísla toda la flota | Media | `product-security`: cuatro ojos, guardrails en el agente, aviso fuera de banda, runbook de compromiso |

## Rollback Plan

- Auto-aislamiento apagado por defecto. Kill switch global, por tenant y por host: los agentes vuelven a sombra en <= 60 s; NO liberan hosts ya aislados (orden firmada o break-glass).
- Sin servidor, el agente aplica la última política cacheada; break-glass libera offline.
- Desinstalar borra servicio, canarios y filtros WFP del proveedor propio.
- Servidor: `docker compose down` + restore de Postgres. Cada PR se revierte solo.

## Dependencies

- Windows Server 2022 o 2025 con despliegue nativo, sin Linux (decisión del 2026-12-09), y dominio/TLS alcanzable desde los endpoints; el stack docker compose en Linux queda como alternativa
- Prerrequisitos del cliente (van en los requisitos de la guía de instalación): salida 443 a `agents.<dominio>` SIN inspección TLS (regla de bypass en su firewall) y DNS estable
- E2: cuentas Apple Developer y Firebase (push); API key de Claude opcional
- E2: acceso a la API de abuse.ch (Auth-Key gratuita); confirmación escrita de términos comerciales antes de habilitarlo en un tenant pago
- E2: relay SMTP para el aviso fuera de banda y el envío de reportes

## Gates antes de vender

No son tareas de código: bloquean el primer cliente pago.

- [ ] Pentest de terceros
- [ ] Revisión legal: Ley 25.326, DPA con cada cliente, posible inscripción de la base de datos ante la AAIP
- [ ] Certificado de firma de código OV/EV comprado, con la clave fuera de las máquinas de desarrollo (S2)
- [ ] Confirmación escrita de abuse.ch/Spamhaus, solo si se habilita el feed para un tenant pago
- [ ] Passkeys (WebAuthn) para los roles owner y approver (C4, decisión del CISO)
- [ ] Copia append-only de la auditoría en bucket con Object Lock, habilitada (C5, decisión del CISO)

## Success Criteria

- [ ] E1: simulador de cifrado en laboratorio dispara Critical "habría aislado" en 100% de corridas, <= 2 s (p95) desde el canario
- [ ] E1: sombra en piloto <= 1 Critical falso por 100 hosts/semana al cerrar calibración
- [ ] E1: agente con CPU promedio < 2% y RAM < 150 MB
- [ ] E1: evento visible en web <= 10 s; test RLS: un tenant nunca ve datos de otro
- [ ] E1: servidor levantado con el instalador en un Windows Server limpio en < 30 min (en Linux, con `deploy/env.example` y compose, como alternativa)
- [ ] E1: el agente rechaza el 100% de los sobres de prueba bien firmados que violan los guardrails (allowlist por ruta, canarios apagados, umbrales o topes fuera de rango)
- [ ] E2: ninguna política que reduce protección se firma sin un segundo aprobador, y `auto_response_enabled` exige los cuatro ojos activos
- [ ] E1: el CI corre `govulncheck`, `gosec`, `gitleaks` y `pnpm audit` desde el primer PR
- [ ] E2: primera escritura a canario → aislamiento efectivo <= 5 s (p95), también sin servidor
- [ ] E2: aislamiento sobrevive reinicio y kill del agente; canal de consola sigue abierto
- [ ] E2: reporte base <= 60 s del aislamiento, sin LLM
- [ ] E2: un hash publicado en el feed llega a todos los agentes conectados en <= 24 h y su ejecución suma al score; si el feed falla, el agente sigue con la última versión

## Size Forecast (grueso, lo afina sdd-tasks)

| Entrega | Líneas | PRs de <= 400 |
|---|---|---|
| 1 | 18.500 a 19.500 | 56 |
| 2 | 12.000 a 13.000 | 38 |

Incluye `product-security`: en E1 suma límites de `policyguard`, bloqueo de login, secretos por archivo y CI de seguridad; en E2, cuatro ojos, guardrail de red, evidencia local, aviso por email, copia externa de auditoría y rotación de claves. Cifras de `tasks.md` (94 slices).

Muy por encima de 400 líneas: PRs encadenados con `auto-chain` y `stacked-to-main` (decisión del CISO, sin decisión pendiente).
