# Proposal: MVP detectar y aislar (`mvp-detect-and-isolate`)

**Decisión**: agente Windows propio (Go) que detecta comportamiento de ransomware y decide LOCALMENTE, más un plano de control self-hosted. Dos entregas: la Entrega 1 (solo modo sombra) se pilotea sola.

## Supuestos a confirmar

| # | Supuesto (default) | Si decidís otra cosa |
|---|---|---|
| S1 | Plano de control self-hosted en un servidor tuyo; diseño multi-tenant listo para SaaS | On-prem por cliente: instalador por cliente y revisar licencias. SaaS ya: alta disponibilidad y facturación entran |
| S2 | Piloto con certificado interno/autofirmado; certificado real de firma antes de vender (fuera del MVP) | Comprarlo ya: menos fricción con Defender, costo antes del piloto |
| S3 | Activos `protegido` (DC, ERP, backup) nunca se aíslan solos. En Critical: contención parcial (matar proceso, cortar SMB saliente) + aprobación humana obligatoria para aislar | Auto-aislar con excepciones: más protección, más riesgo de parar el negocio |
| S4 | High (70 a 89) sin aprobar en N min (default 10): escalar a contacto secundario; nunca auto-aislar solo por timeout | Auto-aislar tras timeout: menos daño si nadie responde, falsos positivos con impacto |
| S5 | A Claude solo van metadatos sanitizados (sin contenido ni credenciales), opt-in por tenant, flag apagado por defecto | Más datos: mejor narrativa, requiere cláusulas contractuales |
| S6 | Piloto: menos de 100 equipos Windows 10/11 + Server 2016+, Defender presente y usado como señal | Otro EDR o más equipos: cambian integración, pruebas de conflicto y dimensionamiento |

## Intent

Las PyMEs sin SOC 24/7 se enteran del ransomware con todo cifrado: el cifrado tarda minutos, la reacción humana horas. Hay que detectar en el endpoint y contener en segundos, sin depender de la nube ni de un LLM, con humano en el circuito donde el riesgo de negocio lo exige.

## Scope

| Entrega | Incluye |
|---|---|
| **1. Detectar en sombra** | Agente (servicio Go): canarios, ETW (telemetría de eventos de Windows), señales de sabotaje (VSS, bcdedit, servicios de backup), Defender como señal. Score local por host. Modo sombra (registra qué HABRÍA hecho). Enrolamiento: URL del servidor + token de un solo uso al instalar, mTLS, heartbeat. Servidor Go + NATS JetStream + Postgres con RLS (Row-Level Security) por tenant. Web Next.js mínima (hosts, score, incidentes, etiqueta `protegido`). Deploy: `docker compose`, `.env.example`, proxy TLS, guía |
| **2. Responder** | Aislamiento WFP (Windows Filtering Platform) escalonado y persistente; contención parcial (S3). Liberación firmada + break-glass offline. Kill switch. App Expo: push + aprobación con challenge firmado y biometría; escalamiento (S4). Auditoría inmutable. Reporte por plantilla inmediato + narrativa Claude opcional (S5). Feed comunitario mínimo: el servidor descarga a diario hashes de ransomware de abuse.ch y los distribuye a los agentes como una señal más del score |

**Fuera de alcance**: sensor de red Zeek/Suricata y colector de sitio (fase 2); minifiltro, PPL/ELAM; agentes Linux/macOS; otros feeds (MISP, SigmaHQ, YARA) y reglas propuestas por IA; integración firewall/switch; certificado comercial; cluster/HA; verificación activa de backups.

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

### Modified Capabilities
None (greenfield).

## Approach

- Edge-first: el agente detecta y decide; el servidor agrega y muestra. Ni nube ni LLM en el camino caliente.
- Score: severidad x confianza, noisy-OR con decaimiento; canario tocado fuera de allowlist = 100.
- Política versionada empujada por el servidor y cacheada en el agente (rige sin red).
- Canal saliente mTLS; el permit WFP usa IPs del servidor resueltas antes de aislar.
- Contratos compartidos (OpenAPI + esquemas de eventos) generan tipos Go y TS.

## Affected Areas

| Path | Impact | Qué |
|---|---|---|
| `agent/` | New | Servicio Windows: sensores, score, respuesta, canal |
| `server/` | New | API, ingesta NATS, workers, migraciones |
| `web/` | New | Next.js |
| `mobile/` | New | Expo (E2) |
| `contracts/` | New | OpenAPI + esquemas |
| `deploy/` | New | `docker-compose.yml`, `.env.example`, proxy, backup |
| `docs/` | New | Instalación, runbooks de piloto y rollback |

## Risks

| Riesgo | Prob. | Mitigación |
|---|---|---|
| Falso positivo aísla un activo crítico | Media | S3, allowlist, sombra, kill switch |
| Tamper con privilegios SYSTEM | Media | WFP persistente, watchdog, heartbeat perdido como señal |
| Archivos cifrados antes de aislar | Alta | Canarios + corte SMB primero; expectativa explícita con el cliente |
| Defender marca al agente autofirmado | Media | Prueba temprana en piloto, exclusiones, S2 |
| Tamaño y scope creep | Alta | Dos entregas, PRs encadenados |

## Rollback Plan

- Auto-aislamiento apagado por defecto. Kill switch global, por tenant y por host: los agentes vuelven a sombra en <= 60 s; NO liberan hosts ya aislados (orden firmada o break-glass).
- Sin servidor, el agente aplica la última política cacheada; break-glass libera offline.
- Desinstalar borra servicio, canarios y filtros WFP del proveedor propio.
- Servidor: `docker compose down` + restore de Postgres. Cada PR se revierte solo.

## Dependencies

- Servidor Linux con Docker y dominio/TLS alcanzable desde los endpoints
- E2: cuentas Apple Developer y Firebase (push); API key de Claude opcional
- E2: acceso a la API de abuse.ch (posible Auth-Key gratuita; a verificar en diseño)

## Success Criteria

- [ ] E1: simulador de cifrado en laboratorio dispara Critical "habría aislado" en 100% de corridas, <= 2 s (p95) desde el canario
- [ ] E1: sombra en piloto <= 1 Critical falso por 100 hosts/semana al cerrar calibración
- [ ] E1: agente con CPU promedio < 2% y RAM < 150 MB
- [ ] E1: evento visible en web <= 10 s; test RLS: un tenant nunca ve datos de otro
- [ ] E1: servidor levantado desde `.env.example` en Linux limpio en < 30 min
- [ ] E2: primera escritura a canario → aislamiento efectivo <= 5 s (p95), también sin servidor
- [ ] E2: aislamiento sobrevive reinicio y kill del agente; canal de consola sigue abierto
- [ ] E2: reporte base <= 60 s del aislamiento, sin LLM
- [ ] E2: un hash publicado en el feed llega a todos los agentes conectados en <= 24 h y su ejecución suma al score; si el feed falla, el agente sigue con la última versión

## Size Forecast (grueso, lo afina sdd-tasks)

| Entrega | Líneas | PRs de <= 400 |
|---|---|---|
| 1 | 9.000 a 12.000 | 25 a 30 |
| 2 | 6.500 a 9.000 | 17 a 22 |

Muy por encima de 400 líneas: requiere PRs encadenados (`ask-on-risk`).
