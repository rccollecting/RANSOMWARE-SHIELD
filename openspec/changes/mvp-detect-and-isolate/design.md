# Design: MVP detectar y aislar (`mvp-detect-and-isolate`)

Fecha: 2026-12-08. Entradas: `proposal.md`, `exploration.md`, `openspec/config.yaml` y decisiones del CISO del mismo día (§18).
Actualización 2026-12-09: el product owner pide que todo el portal corra en Windows ("no quiero nada en Linux"). El despliegue de referencia pasa a ser nativo en Windows Server (§19); el `docker compose` sobre Linux queda como alternativa.
Leyenda: [V] verificado hoy en fuente web (ver §16) o, en §19, en el código fuente local. [NV] sin verificar: confirmar antes o durante la implementación.

## 0. La respuesta primero

| Tema | Decisión |
|---|---|
| Forma | Monorepo. Agente y servidor en Go con puertos y adaptadores (hexagonal). El dominio (score, decisión, incidentes) es Go puro y se testea en Linux sin Windows |
| Detección | Sensores en el agente: canarios, ETW (wrapper propio sin CGO), Event Log (Defender, SCM) y sondas de estado (shadow copies) |
| Score | `p = severidad × confianza × decaimiento`, noisy-OR con tope por tipo de señal: una sola señal ruidosa no llega a Critical, el canario sí |
| Aislamiento | WFP con `github.com/tailscale/wf`: proveedor y sublayer propios, filtros persistentes + boot-time. Etapa 1 corta SMB saliente, etapa 2 aísla todo. Permit al servidor por app-id + IP:443 |
| Canal del agente | `wss://agents.<dominio>` por 443, mTLS terminado en Caddy, NATS con una cuenta por tenant (JWT + nkey) |
| Plano de control | Un binario Go (`shieldd api / ingest / worker`), NATS JetStream, Postgres con RLS forzada, Caddy. Referencia: servicios nativos de Windows Server 2022/2025, sin Linux, WSL2 ni contenedores (§19). Alternativa: `docker compose` sobre Linux |
| Confianza | Todo lo que manda el servidor (política, comandos, kill switch, bundle de intel) va firmado con Ed25519. El agente lo verifica, también al leerlo de su caché |
| Humano en el circuito | Aprobación móvil con challenge de un solo uso, firmado con clave P-256 atada a biometría. El timeout escala, nunca aísla |
| Reporte | Plantilla inmediata. Narrativa Claude asíncrona, opt-in, sin herramientas, salida JSON con esquema, modelo configurable (default `claude-opus-5-5`) |
| Tests | `go test` (unit en cualquier SO, integración Windows con tag), testcontainers para Postgres y NATS, Vitest, Jest, Playwright, laboratorio Hyper-V con simulador propio `ransim` |
| Seguridad del producto | El servidor es un objetivo: cuatro ojos para cambios que reducen protección, guardrails embebidos en el agente, aviso por email fuera de banda (E2), TOTP para todos, sin auto-update remoto, secretos por archivo, CI seguro desde el primer PR. Ver §18 |

## 1. Enfoque técnico

Edge-first, como pide el proposal: el agente detecta, puntúa y decide con la última política firmada que tiene en caché. El servidor agrega, guarda, notifica y gestiona aprobaciones, pero nunca está en el camino caliente. El LLM vive solo en el worker de reportes.

- **Entrega 1** construye sensores, score, modo sombra, enrolamiento, servidor, RLS y web mínima.
- **Entrega 2** conecta el ejecutor de respuesta (WFP, kill), kill switch, mobile, feed y narrativa. Todo detrás de flags apagados por defecto.

## 2. Topología de despliegue

```
 Sitio del cliente                         Internet         Windows Server (servicios nativos, §19)
 +---------------------------+                              +---------------------------------------+
 | Windows 10/11, Server 2016+|  443 wss + mTLS             | caddy :443 / :80 (ACME)               |
 |  ShieldAgent (SYSTEM)     |----------------------------->|  agents.<dom>: cert de cliente oblig. |
 |  ShieldWatchdog           |  443 https + mTLS (intel,    |     /nats -> nats (websocket)         |
 |  C:\ProgramData\...       |   renovación de cert)        |     /v1/* -> api                      |
 +---------------------------+                              |  app.<dom>: TLS normal                |
 Navegador / App Expo ------ 443 https (app.<dom>) -------->|     /api/* -> api   /* -> web         |
                                                            | api | ingest | worker  (shieldd)      |
 FCM / APNs <------------- worker (push) -------------------| nats (JetStream, cuenta por tenant)   |
 abuse.ch, Anthropic API <- worker (salida, opcional) ------| postgres (solo loopback)              |
                                                            | backup (tarea programada, age)        |
                                                            +---------------------------------------+
```

| Flujo | Origen a destino | Puerto | Autenticación |
|---|---|---|---|
| Canal del agente | agente a caddy a nats (websocket) | 443 | mTLS (CA de agentes) + JWT/nkey de NATS |
| Enrolamiento | agente a `app.<dom>/api/v1/agent/enroll` | 443 | token de un solo uso |
| Bundles de intel, renovación de cert | agente a `agents.<dom>/v1/*` | 443 | mTLS |
| Web y mobile | navegador/app a `app.<dom>` | 443 | sesión + TOTP; firma de dispositivo para aprobar |
| Push | worker a FCM HTTP v1 / APNs | 443 saliente | cuenta de servicio / clave .p8 |

**Cómo encuentra el agente al servidor**: configuración explícita, sin auto-discovery. El instalador recibe `SERVER_URL` (y `SERVER_CA_PIN` opcional si en el piloto el TLS es autofirmado). El enrolamiento devuelve `agents_url` y `server_ips`. En cada heartbeat el agente refresca `server_ips` (unión de lo que informa el servidor vía `SHIELD_PUBLIC_IPS` y su propia resolución DNS) y lo guarda: el permit WFP usa esa lista porque, aislado, no hay DNS. Requisito: IP pública estable para `agents.<dom>` y sin CDN delante.

**Desarrollo y despliegue**: el agente compila con `GOOS=windows` sin CGO desde cualquier SO. En producción el plano de control corre como servicios nativos de Windows Server (§19); en el diagrama, `web` son archivos estáticos que sirve Caddy y `api`, `ingest` y `worker` escuchan solo en loopback. El `docker compose` (`deploy/docker-compose.yml` + `deploy/docker-compose.dev.yml`; el nombre no es `override` porque `.gitignore` ya ignora `docker-compose.override.yml`) queda para desarrollo, CI (integración, E2E) y como despliegue alternativo en Linux.

### Variables de `deploy/.env.example` (alternativa Linux; en Windows las mismas variables viven en los archivos `.env` de servicio de §19.3)

| Variable | Uso |
|---|---|
| `SHIELD_APP_DOMAIN`, `SHIELD_AGENTS_DOMAIN`, `ACME_EMAIL` | Caddy y URLs públicas |
| `SHIELD_PUBLIC_IPS` | IPs que los agentes siguen permitiendo estando aislados |
| `POSTGRES_PASSWORD_FILE`, `SHIELD_DB_APP_PASSWORD_FILE` | roles `shield_owner` y `shield_app` (ruta a Docker secret, §18.5) |
| `SHIELD_MASTER_KEY_FILE` | ruta al archivo con 32 bytes base64: cifra en reposo claves de firma, CA y secretos. El valor nunca va en `.env` (§18.5) |
| `SHIELD_SECRETS_DIR` | `/run/secrets`, montado desde `deploy/secrets/` (ya ignorado por git) |
| `SHIELD_HEARTBEAT_SECONDS` | default 15 |
| `SHIELD_ENV` | `production` (default) o `dev`. En `production` se exigen secretos por archivo (§18.5) |
| `SHIELD_ADMIN_ALLOWED_CIDRS` | opcional, vacío = sin restricción: redes que pueden abrir la consola en `app.<dom>` (§18.4) |
| `PUSH_FCM_CREDENTIALS_FILE`, `PUSH_APNS_KEY_FILE`, `PUSH_APNS_KEY_ID`, `PUSH_APNS_TEAM_ID`, `PUSH_APNS_TOPIC`, `PUSH_APNS_ENV` | push (E2) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD_FILE`, `MAIL_FROM` | aviso fuera de banda y envío de reportes (E2, §18.3) |
| `FEED_ENABLED=false`, `ABUSECH_AUTH_KEY_FILE` | feed (E2) |
| `LLM_ENABLED=false`, `ANTHROPIC_API_KEY_FILE`, `CLAUDE_MODEL=claude-opus-5-5` | narrativa (E2) |
| `BACKUP_CRON`, `BACKUP_RETENTION_DAYS=14`, `BACKUP_OFFSITE_URL` (opcional) | backup |

**Backup**: en Windows, tarea programada con `pg_dump -Fc` diario cifrado con `age`, retención 14 días, copia offsite opcional (§19.8). RPO de 24 h en el MVP. Igual de crítico: respaldar `deploy/secrets/` (CA, claves de firma, operador NATS) cifrado y fuera del servidor (§18.5). Si se pierden, hay que re-enrolar todos los agentes. Restore en `docs/runbooks/restore.md`.

**Requisitos de red del cliente** (van en `docs/install.md`): salida 443 a `agents.<dom>` SIN inspección TLS (regla de bypass en el firewall del cliente, porque la inspección rompe mTLS), salida 443 a `app.<dom>` para enrolar, y DNS estable.

## 3. Repo y límites de módulos

```
agent/                      módulo Go (Windows)
  cmd/shield-agent/         servicio + CLI (breakglass, status, uninstall)
  cmd/shield-watchdog/
  internal/domain/          señal, score, decisión, política, allowlist (PURO)
  internal/app/             pipeline y casos de uso
  internal/ports/           interfaces
  internal/adapters/
    windows/{etw,wfp,evtlog,canary,vss,proc,svc}/   //go:build windows
    natsx/  store/ (bbolt)  fake/ (dobles en memoria)
  packaging/msi/            instalador (no "build/": está en .gitignore)
  testdata/traces/          trazas JSONL para replay (no "samples/": está en .gitignore)
server/                     módulo Go (Windows Server; también Linux)
  cmd/shieldd/              api | ingest | worker | migrate | pki
  internal/{domain,app,ports,adapters}/   adapters: postgres, natsx, pki, push, claude, abusech
  migrations/               SQL (goose) con RLS
contracts/                  openapi/shield.v1.yaml, gen/go, gen/ts
  policyguard/              límites seguros y clasificación de cambios de política (Go, solo stdlib, §18.2)
web/                        Next.js (App Router, TS)
mobile/                     Expo (dev build, TS)
tools/ransim/               simulador de cifrado para laboratorio: módulo Go propio, tag ransimlab (§18.8)
lab/                        escenarios PowerShell en Hyper-V
deploy/windows/             referencia: instalador PowerShell, versions.json, Caddyfile, nats.conf, backup, tests Pester (§19)
deploy/                     alternativa Linux: compose, .env.example, caddy/, nats/
docs/                       instalación y runbooks en español
go.work                     une agent, server, contracts/gen/go
pnpm-workspace.yaml         web, mobile, contracts/gen/ts
```

Reglas de dependencia (las controla un test de arquitectura sobre `go list -deps`):
- `domain` solo importa stdlib. Nada de `adapters` ni `golang.org/x/sys/windows`.
- `app` depende de `domain` y `ports`. `adapters` implementa `ports`.
- `agent` y `server` no se importan entre sí. Solo comparten `contracts/gen/go` y `contracts/policyguard`.
- Nada del producto importa `tools/ransim`.

## 4. Agente

### 4.1 Pipeline

```
sensores (goroutines) --Signal--> enriquecedor (PID -> imagen, hash, firmante, allowlist; con caché)
  --> motor de score (puro, 1 goroutine) --Assessment--> decisor (puro: política, perfil, modo, kill switch)
  --> ejecutor (kill / WFP)    y    outbox bbolt --> NATS (cuando hay red)
```

Sin I/O de red en el camino caliente. El enriquecedor calcula hash y firmante cuando arranca cada proceso (y al iniciar el agente, para los procesos ya vivos). Así, el chequeo de allowlist ante un canario es una lectura de caché. Si falta el dato: timeout de 300 ms y se sigue como "no permitido".

### 4.2 Sensores

| Sensor | Fuente | Señales | Entrega |
|---|---|---|---|
| Canarios | Señuelos docx/xlsx/pdf válidos, nombres `!0...` rotados cada 30 días, atributo `NOT_CONTENT_INDEXED`. En Documentos, Escritorio e Imágenes de cada perfil, raíz de volúmenes y raíz de shares locales, nunca dentro de carpetas sincronizadas (ver abajo). PID por ETW Kernel-File; respaldo `ReadDirectoryChangesW` (sin PID) y verificación de hash cada 60 s | `canary_modified` (escritura, renombre, borrado; leer NO dispara) | E1 |
| Actividad de archivos | ETW `Microsoft-Windows-Kernel-File` {EDD08927-9CC4-4E65-B970-C2560FB5C289} [V GUID], solo keywords de create/write/rename/delete [NV keywords e IDs]. Agregado por PID en ventanas de 10 s | `mass_file_modification`, `extension_change_burst`, `ransom_note_created` | E1 |
| Procesos | ETW `Microsoft-Windows-Kernel-Process` [NV GUID y campos]. Línea de comandos leída al inicio con `NtQueryInformationProcess` [NV carrera con procesos cortos]; 4688 de Security si el cliente ya audita línea de comandos | `shadow_copy_delete_cmd`, `bcdedit_recovery_disabled`, `backup_catalog_delete_cmd`; hash para `intel_hash_match` (E2) | E1 |
| Estado de recuperación | Sonda WMI `Win32_ShadowCopy` cada 30 s; eventos SCM 7036/7040/7045 [NV] sobre una lista de servicios de backup y AV | `shadow_copy_count_drop`, `backup_service_stopped` | E1 |
| Defender | `EvtSubscribe` a `Microsoft-Windows-Windows Defender/Operational`: 1116/1117 [V secundaria], 1123/1124 CFA [V], 5001 [V secundaria], 5007 [V] | `defender_detection`, `defender_cfa_block`, `defender_tamper` | E1 |
| Tamper | watchdog, SCM, reconciliación de WFP, sesión ETW caída | `agent_tamper` | E1 |

- **Reglas de detección como datos** (decisión CISO): los patrones de líneas de comando de sabotaje NO van en el código Go ni embebidos en el binario (un binario con cadenas de ataque lo marca el antivirus del cliente). Viven en `agent/rules/sabotage.json`, se cargan en runtime desde el directorio de datos del agente y viajan firmadas (Ed25519) con el bundle de política. `app/cmdmatch.go` es un motor genérico (imagen, frases de tokens, comodines, alcance por segmento o línea, atribución propia o al padre). El corpus de pruebas (reglas y líneas de ejemplo) está en `app/testdata/` y se lee en runtime. Sin exclusiones de antivirus ni ofuscación.
  - **Flujo de firma y carga** (1.25.5): `agent/rules/sabotage.json` es solo la FUENTE sin firmar. La plataforma lo envuelve en un sobre de `kind: "rules"` (mismo sobre Ed25519 de 4.6: `sigs[]`, `kid`, `seq` anti-replay, tenant y target), firmado con la clave de plataforma fijada en el agente. `app.RulesManager` verifica y valida el contenido (tope de reglas, frases, longitudes y 256 KiB; sin regex, el matcher es de tokens y comodines, sin backtracking), persiste el último sobre válido en el directorio de datos (`rules.signed.json`, reescrito atómicamente) y lo reverifica al arrancar sin exigir vigencia, para que un agente sin red conserve sus reglas. Un bundle inválido, viejo (seq no mayor) o demasiado grande se rechaza y se conservan las reglas vigentes. Sin ningún bundle válido el agente corre sin reglas y avisa (`sensor_degraded`), nunca en silencio. El intercambio es atómico (puntero), y `Subscribe` entrega cada juego nuevo a `proc.Sensor.SetRules`; el transporte llega en 1.30.
- **Shares**: si un canario de un share lo modifica `System` (PID 4), el atacante es REMOTO. Ese host (casi siempre `protegido`) no se aísla por eso. Emite `canary_share_remote`, intenta identificar la IP cliente (log `Microsoft-Windows-SMBServer` [NV]) y en E2 bloquea SMB entrante solo desde esa IP. El servidor le pasa la atribución al host origen si está enrolado.
- **Carpetas sincronizadas** (decisión CISO D): el agente NO pone canarios en OneDrive, Google Drive ni Dropbox. Motivo: Files On-Demand puede deshidratar o tocar el archivo (falso Critical) y la sincronización replica el señuelo a otros equipos. Detecta raíces de sincronización por las registradas en la Cloud Files API (`SyncRootManager`), las cuentas de OneDrive en el registro, `info.json` de Dropbox y la unidad virtual o carpetas espejo de Google Drive [NV las cuatro]. Escanea al iniciar, al iniciar sesión un usuario y cada 1 h. Si una ubicación cae en una raíz sincronizada, la saltea, pone el canario en la raíz del perfil (si tampoco está sincronizada) y reporta las omitidas en el heartbeat. Si una carpeta empieza a sincronizarse después, el agente borra su canario (sus propias operaciones no disparan señal). Con Known Folder Move la cobertura queda en raíz del perfil, raíz de volúmenes y shares: se acepta.
- **ETW**: sesión en tiempo real propia (`RansomwareShield-RT`) con `FlushTimer` de 1 s, dentro del presupuesto de p95 ≤ 2 s [NV latencia real]. Si la sesión muere, el agente la recrea y emite `agent_tamper`.

### 4.3 Score

1. Por señal `i`: `p_i = severidad × confianza × 0.5^(edad / H)`, con `H = 60 s`. Se descarta lo más viejo que `W = 300 s`.
2. Por tipo `k`: `P_k = min(tope_k, 1 − Π(1 − p_i))`.
3. Por familia `f` (decisión del CISO, 2026-12-08): `F_f = min(max(tope_k de sus tipos), 1 − Π_k∈f (1 − P_k))`. Los tipos de una misma familia son UN testigo.
4. Host: `score = round(100 × (1 − Π_f (1 − F_f)))`.
5. Disparo directo: `canary_modified` de un proceso no permitido da `score = 100`, sin topes.
6. Critical exige al menos 2 familias distintas con aporte > 0, o un canario. Con una sola familia el score se recorta a `Critical − 1`.

Familias, fijas en el código (no viajan en la política): `file_activity` = {`mass_file_modification`, `extension_change_burst`}; `ransom_note` = {`ransom_note_created`}; `sabotage` = {`shadow_copy_delete_cmd`, `backup_catalog_delete_cmd`, `bcdedit_recovery_disabled`, `shadow_copy_count_drop`, `backup_service_stopped`, `defender_tamper`}; `defender` = {`defender_detection`, `defender_cfa_block`}; `intel` = {`intel_hash_match`}; `tamper` = {`agent_tamper`}; `canary` = {`canary_modified`}.

El tope por tipo y la regla de familias son la regla de **corroboración**: un sensor ruidoso solo (por ejemplo, un build o una sincronización que emiten escritura masiva Y ráfaga de extensión del mismo proceso) llega como mucho a High y pide humano. Para Critical hacen falta dos familias independientes o un canario. Una ráfaga de renombres más una nota de rescate (o más sabotaje de recuperación) sí corrobora.

Pesos por defecto (viajan en la política y se calibran en sombra):

| Señal | Sev. | Conf. | p | Tope del tipo |
|---|---|---|---|---|
| `canary_modified` | 1.0 | 1.0 | 1.0 | directo (100) |
| `shadow_copy_delete_cmd` | 0.9 | 0.8 | 0.72 | 0.80 |
| `backup_catalog_delete_cmd` (wbadmin) | 0.9 | 0.8 | 0.72 | 0.80 |
| `bcdedit_recovery_disabled` | 0.8 | 0.8 | 0.64 | 0.70 |
| `shadow_copy_count_drop` | 0.8 | 0.7 | 0.56 | 0.70 |
| `extension_change_burst` (≥ 50 renombres a la misma extensión nueva en 10 s) | 0.9 | 0.7 | 0.63 | 0.80 |
| `mass_file_modification` (≥ 200 escrituras o renombres en ≥ 5 carpetas en 10 s) | 0.8 | 0.6 | 0.48 | 0.75 |
| `ransom_note_created` (mismo nombre en ≥ 5 carpetas o patrón conocido) | 0.8 | 0.7 | 0.56 | 0.70 |
| `defender_detection` (familia ransomware / otra) | 0.9 / 0.5 | 0.8 / 0.7 | 0.72 / 0.35 | 0.80 |
| `defender_cfa_block` / audit | 0.7 / 0.5 | 0.6 | 0.42 / 0.30 | 0.70 |
| `defender_tamper` (5001, exclusión nueva en 5007) | 0.7 | 0.6 | 0.42 | 0.60 |
| `backup_service_stopped` | 0.6 | 0.6 | 0.36 | 0.60 |
| `agent_tamper` | 0.7 | 0.7 | 0.49 | 0.60 |
| `intel_hash_match` (E2) | 0.9 | 0.85 | 0.765 | 0.85 |

Ejemplos: `vssadmin delete` + escritura masiva = 85 (High). Sumale ráfaga de extensión = 94 (Critical; sabotaje y actividad de archivos son dos familias, y la actividad de archivos topa en 0.80). Hash del feed solo = 77 (High); con cualquier comportamiento, Critical.

- **Umbrales**: High ≥ 70, Critical ≥ 90 (en la política).
- **Histéresis**: bajar de nivel exige `score < umbral − 10` durante 120 s. Se emiten decisiones solo en cambios de nivel.
- **Allowlist**: por SHA-256, o por firmante Authenticode verificado (`WinVerifyTrust`) + ruta. Ruta sola NO se acepta, y el agente lo hace cumplir aunque la política venga firmada (§18.2). Señal de proceso permitido = `p = 0` y queda en el log. Límite honesto: inyectar código en un proceso permitido evade esto.

### 4.4 Decisión y respuesta (función pura `Decide`)

| Nivel | Host normal, modo enforce | Host `protegido` (S3) | Modo sombra o kill switch activo |
|---|---|---|---|
| High (70 a 89) | incidente + aprobación humana. Sin acción de red | igual | registra "habría pedido aprobación" (el incidente igual se crea) |
| Critical (≥ 90) | 1) matar el árbol del PID atribuido, 2) etapa 1: SMB saliente, 3) etapa 2: aislamiento total | 1) matar proceso, 2) etapa 1: SMB saliente, 3) pedir aprobación humana para el aislamiento total | registra "habría hecho: ..." |
| Comando humano firmado (aislar o liberar) | se ejecuta | se ejecuta | se ejecuta: el kill switch apaga lo AUTOMÁTICO, no lo manual |

- Nunca se matan procesos críticos (System, smss, csrss, wininit, services, lsass, winlogon), ni procesos permitidos, ni sin atribución.
- Auto-respuesta apagada por defecto: `policy.response.auto_enabled=false` hasta que el tenant la active después de calibrar en sombra.

### 4.5 Aislamiento WFP

Librería `github.com/tailscale/wf` [V BSD-3, en producción en Tailscale, API inestable]. Sesión NO dinámica (las dinámicas borran sus filtros al cerrarse). Proveedor y sublayer propios, con GUID fijo y persistentes.

| Filtro | Capas | Condición | Acción | Peso | Etapa |
|---|---|---|---|---|---|
| F1 | ALE_AUTH_CONNECT v4/v6 | TCP, puerto remoto 445 o 139 | block | 10 | 1 |
| F2 | ALE_AUTH_CONNECT + ALE_AUTH_RECV_ACCEPT v4/v6 | todo | block | 1 | 2 |
| F3 | ALE_AUTH_CONNECT v4/v6 | app-id del agente + IP remota en `server_ips` + TCP 443 | permit duro (limpia el derecho de acción) [NV] | 15 | 2 |
| F4 | ambas | loopback | permit | 15 | 2 |
| F5 | ambas | DHCP: UDP 67/68 (v4), 546/547 (v6) | permit | 15 | 2 |
| F6 | ambas | IP remota en `mgmt_ips` (opcional) | permit | 15 | 2 |

- **Persistencia**: todos con flag persistente + copia boot-time para cubrir el arranque antes del BFE [NV semántica exacta]. Matar el agente o reiniciar no levanta el aislamiento.
- **Etapas separadas**: cada una es su propia operación. Si falla la 2, la 1 queda puesta.
- **Conexiones ya abiertas**: los filtros ALE autorizan conexiones nuevas. Se cuenta con la reautorización de WFP al cambiar la política [NV] y además se resetean las sesiones TCP 445/139 IPv4 con `SetTcpEntry` [NV]. Test de laboratorio obligatorio: una sesión SMB abierta se corta en ≤ 1 s.
- **DHCP permitido** para que el host no pierda la IP (y con ella el canal) en aislamientos largos.
- **Estado local** en bbolt: `none -> smb_cut -> isolated -> releasing -> none`. Al iniciar, reconcilia: si el estado dice aislado y faltan filtros, los reaplica y emite `agent_tamper`. Si hay filtros y se perdió el estado, los mantiene (falla cerrada) y reporta "aislado huérfano".
- **Liberación**: solo con comando `release` firmado por el servidor, o break-glass. Borra todos los filtros cuyo proveedor es el nuestro.
- **Break-glass offline**: `shield-agent breakglass` (admin local) muestra un challenge corto ligado a `host_id + isolation_id`. El admin obtiene el código en la web (o con el sobre de recuperación del tenant) = HMAC-SHA256(secreto de break-glass del host, challenge) truncado a 10 dígitos. El secreto se entrega al enrolar y se guarda cifrado con DPAPI de máquina. El uso se audita y se sube al reconectar. Límite honesto: un atacante con SYSTEM puede borrar filtros igual. Break-glass es usabilidad y auditoría, no una barrera contra un admin.
- **Desinstalar** borra filtros, sublayer y proveedor. Remoción manual documentada en `docs/runbooks/break-glass.md`. `netsh advfirewall` queda solo como procedimiento manual, nunca automático.

### 4.6 Política, firmas y anti-replay

Sobre firmado. Se firman los bytes exactos, así no hace falta canonicalizar JSON:

```json
{"payload":"<base64 del JSON>","sigs":[{"kid":"tenant-<id>-2026-12","sig":"<base64 Ed25519>"}]}
```

- `payload` lleva `kind` (`policy|command|killswitch|intel`), `tenant_id`, `target` (agent id o `*`), `seq` monotónico, `issued_at`, `expires_at` y `body`. Los comandos vencen a los 10 min, con tolerancia de reloj de ±5 min corregida con la hora que manda el heartbeat.
- `sigs` es una LISTA (C2, fase 2): el MVP emite una firma; el agente acepta con al menos una válida de la clave del tenant, ignora las de `kid` desconocido y rechaza una lista vacía.
- El agente fija la clave pública del tenant al enrolar (y la de plataforma, para intel). Rechaza firma inválida, `seq` menor o igual al último aplicado, vencidos y otro tenant.
- La política cacheada se re-verifica al cargarla. Si no verifica, el agente arranca en sombra con defaults embebidos.
- Además de la firma, toda política pasa por los guardrails embebidos (§18.2), al recibirla y al cargarla de la caché. Una firma válida NO alcanza.
- Tipos de comando cerrados (`isolate`, `release`, ...). Un `kind` desconocido se rechaza y se audita: no hay `update` (§18.6).
- Política v1: `version`, `mode` (`shadow|enforce`), `response.auto_enabled`, `thresholds`, `weights`, `decay`, `allowlist`, `canaries`, `host_overrides.protected`, `server_ips`, `mgmt_ips`, `heartbeat_seconds`, `killswitch_epoch`.

### 4.7 Tamper y watchdog

- Dos servicios LocalSystem (`ShieldAgent`, `ShieldWatchdog`) que se vigilan por named pipe cada 5 s y se reinician entre sí. Acciones de recuperación del SCM y DACL del servicio que niega stop a quien no sea SYSTEM.
- Binarios en `C:\Program Files\RansomwareShield\`, datos en `C:\ProgramData\RansomwareShield\`, ACL SYSTEM y Administrators.
- Claves del agente (cert TLS P-256, seed nkey) cifradas con DPAPI de máquina. TPM queda para una fase posterior.
- Heartbeat perdido de un host sano: el servidor abre un incidente `heartbeat_lost` (señal del lado servidor, no del score local).

## 5. Plano de control

### 5.1 Servicios (`shieldd`, una sola imagen)

| Proceso | Qué hace |
|---|---|
| `api` | REST (OpenAPI) para web y mobile, enrolamiento, rutas de agente con mTLS (intel, renovación), políticas, kill switch |
| `ingest` | consumidores JetStream por tenant, valida esquema, escribe Postgres, máquina de estados de incidentes, responde `hb.*` y `rpc.*` |
| `worker` | jobs (push, reporte, narrativa), timers de escalamiento (poll a Postgres cada 10 s), cron (feed, particiones, certificados, hosts mudos) |
| `migrate`, `pki` | migraciones con goose; bootstrap de CA y claves (`shieldd pki init`) |

Procesos sin estado: se pueden replicar más adelante.

### 5.2 NATS JetStream

Modo operador: una cuenta por tenant + una cuenta `SHIELD` para jobs internos [NV detalle del resolver; alternativa: auth callout]. Al enrolar, el servidor firma un JWT de usuario para la nkey pública del agente, con permisos solo sobre sus propios subjects. El ingest tiene un usuario de servicio por cuenta.

| Subject (cuenta del tenant) | Sentido | Tipo | Contenido |
|---|---|---|---|
| `evt.<agent>.signal` | agente a servidor | stream `EVENTS` | lote de señales normalizadas |
| `evt.<agent>.decision` | agente a servidor | `EVENTS` | cambio de nivel, contribuyentes, acciones o "habría" |
| `evt.<agent>.response` | agente a servidor | `EVENTS` | resultado (killed, smb_cut, isolated, released) |
| `evt.<agent>.audit` | agente a servidor | `EVENTS` | auditoría local (break-glass, tamper) |
| `hb.<agent>` | agente a servidor | request/reply | heartbeat; responde `server_time`, `policy_version`, `killswitch_epoch`, `pending_cmds`, `server_ips` |
| `rpc.policy.get`, `rpc.cmd.pending`, `rpc.cert.renew` | agente a servidor | request/reply | sobres firmados |
| `cmd.<agent>` | servidor a agente | core | "nudge": hay algo nuevo, andá a buscarlo |
| `ctl.broadcast` | servidor a todos | core | `policy_version` y `killswitch_epoch` firmados |

- `EVENTS`: en archivo, `max_age` 7 días, `max_bytes` 1 GB por tenant, ventana de duplicados de 2 min con `Nats-Msg-Id` = UUID del evento (el outbox reintenta sin duplicar). Consumidor `ingest` durable, ack explícito, `max_deliver` 10.
- `JOBS` (cuenta `SHIELD`): work-queue `jobs.push`, `jobs.report`, `jobs.narrative`, `jobs.feed`. Postgres es la fuente de verdad; NATS solo despierta al worker.
- Los comandos viven en Postgres y el agente los PIDE (por nudge, heartbeat o reconexión). Un agente offline nunca pierde un `release`.

### 5.3 Postgres

| Tabla | Notas |
|---|---|
| `tenants` | `llm_optin` (false), `mode`, `auto_response_enabled` |
| `users` | email, `password_hash` (argon2id), `totp_secret_enc`, `role`, `failed_logins`, `locked_until` |
| `mobile_devices` | `user_id`, `public_key` (P-256 SPKI), `push_token_enc`, `platform`, `revoked_at` |
| `hosts` | `protected`, `mode`, `isolation_state`, `last_seen_at`, `policy_version_applied`, `cert_serial`, `nats_user_pub` |
| `enrollment_tokens` | `token_hash`, `expires_at`, `used_at` (consumo atómico) |
| `policies` | PK `(tenant_id, version)`, `body`, `signature` |
| `policy_change_requests` | `base_version`, `body`, `diff_hash`, `reductions`, `requested_by`, `approved_by`, `status` (`pending, approved, rejected, expired, stale`), `expires_at` (§18.1) |
| `allowlist_entries` | `scope` (tenant/host), `kind` (sha256/signer), `reason`, `expires_at` |
| `signals`, `decisions` | particionadas por mes sobre `ts`, retención 90 días |
| `incidents`, `incident_events` | estados `open, awaiting_approval, contained, resolved, false_positive` |
| `approvals`, `approval_challenges` | `escalate_at`, `escalated_at`, `nonce`, `expires_at`, `used_at` |
| `commands` | `kind`, `seq`, sobre firmado, `delivered_at`, `acked_at`, `result` |
| `reports` | `kind` (template/narrative), `model`, `body` |
| `killswitches` | `scope` (global/tenant/host), `epoch`, `active` |
| `audit_log` | append-only, encadenado por hash (`prev_hash`, `hash`) |
| `intel_bundles` | global, sin `tenant_id`, solo lectura para el rol de la app |

RLS en todas las tablas con `tenant_id` (patrón no obvio):

```sql
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON incidents
  USING      (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
-- en cada request, dentro de una transacción explícita:
SELECT set_config('app.tenant_id', $1, true);  -- true = local a la transacción
```

- Roles: `shield_owner` (migraciones, dueño de las tablas) y `shield_app` (DML, sin `BYPASSRLS`). Sin `app.tenant_id` la política devuelve cero filas: falla cerrada.
- Pool de conexiones: el tenant se setea SIEMPRE dentro de la transacción, nunca a nivel sesión, para que una conexión reciclada no arrastre otro tenant.
- Trabajos entre tenants (escalamientos, feed): una función `SECURITY DEFINER` devuelve solo `(tenant_id, id)` pendientes; cada ítem se procesa después dentro del contexto de su tenant.
- `audit_log`: `REVOKE UPDATE, DELETE` a `shield_app` + trigger que rechaza ambos.

### 5.4 Enrolamiento y PKI

- **PKI**: CA raíz de plataforma (creada por `shieldd pki init`, guardada fuera de línea) y CA emisora de agentes (online, clave cifrada con `SHIELD_MASTER_KEY`). Cert de agente de 30 días, SAN URI `urn:shield:tenant:<t>:agent:<a>`, renovación a los 2/3 por `rpc.cert.renew`.
- **Token**: lo genera un `owner` en la web. Un solo uso, TTL 72 h, guardado como hash. Para despliegues masivos, la web genera un lote de N tokens de un solo uso (CSV) para el script de instalación.
- **Claves**: se generan en el host y nunca salen. Flujo completo en §9.4.

### 5.5 Política y kill switch

- **Política**: el `owner` la edita en la web. La API valida con `policyguard`; si el diff reduce protección, queda como pedido pendiente SIN firmar hasta la aprobación de un segundo usuario (cuatro ojos, §18.1). Después crea la versión N+1 firmada y publica `ctl.broadcast`. El agente la pide, verifica, aplica atómicamente y reporta `policy_version_applied` en el heartbeat. La web muestra el avance. Rollback = publicar una versión nueva con el cuerpo anterior.
- **Kill switch** (global, tenant u host): sube `killswitch_epoch` firmado y publica `ctl.broadcast` en cada cuenta afectada (global = todas). El heartbeat de 15 s es la red de seguridad: peor caso cerca de 15 s + reintento, dentro de los 60 s.
  - El modo efectivo pasa a sombra. NO libera hosts aislados.
  - La web marca los agentes que no confirman en 60 s.
  - Un agente offline sigue con su última política: es la contracara de edge-first y queda documentada.

## 6. Feed de threat intel (E2)

| Aspecto | Decisión |
|---|---|
| Fuente | MalwareBazaar. Auth-Key gratuita de `auth.abuse.ch`, obligatoria desde 2025-06-30, en el header `Auth-Key` [V]. Detrás del puerto `IntelSource` (adaptador `abusech`) para poder cambiar de fuente |
| Pull diario | Export `recent.csv` (últimas 48 h, se regenera cada 5 min, no pedirlo más seguido) [V], filtrado por una lista configurable de familias y tags de ransomware [NV columnas exactas]. Backfill semanal con `POST https://mb-api.abuse.ch/api/v1/`, `query=get_siginfo` por familia (`limit` máximo 1000) [V] |
| Conjunto | SHA-256 deduplicados, TTL 180 días, tope 200.000 |
| Bundle | Versión monotónica. Base semanal + deltas diarios, comprimido, firmado con clave de plataforma (Ed25519). El agente pide `GET agents.<dom>/v1/intel?have=<versión>` con mTLS |
| Uso en el agente | Set en memoria. Hash de cada imagen nueva (caché por FileId + fecha de modificación, se saltean archivos de más de 100 MB). Coincidencia = `intel_hash_match` |
| Si falla | El pull reintenta 3 veces con backoff de 1 h. El agente sigue con el último bundle válido. Firma inválida = se rechaza y se avisa. La web muestra "feed desactualizado" a las 72 h. Nunca frena la detección |
| Licencia | Los Terms de abuse.ch dicen que el uso comercial PUEDE requerir suscripción paga (vía Spamhaus) y el FAQ de MalwareBazaar dice CC0 [V conflicto]. Decisión CISO B: queda en E2 con `FEED_ENABLED=false` por defecto; habilitarlo en un tenant pago exige ANTES una confirmación escrita de términos comerciales de abuse.ch/Spamhaus |

## 7. Web y mobile

**Roles**: `owner` (todo su tenant: usuarios, política, tokens, kill switch de tenant), `approver` (aprobar y liberar), `analyst` (ver, comentar, marcar falso positivo), `viewer` (solo lectura). Aparte, `platform_admin` (alta de tenants, kill switch global), con cada uso auditado.

- **Auth**: cuentas locales con argon2id + TOTP obligatorio para TODOS los roles, incluido `platform_admin` (se enrola en el primer login, antes de ver datos). Límite de intentos por IP y por cuenta y bloqueo temporal (§18.4). La API Go es la única que decide permisos; Next.js nunca toca Postgres.
- **Web** (Next.js, App Router): mismo origen detrás de Caddy (`/api/*` va a la API). Cookie `__Host-` HttpOnly, Secure, SameSite=Strict + token CSRF en mutaciones. Re-autenticación TOTP para liberar, kill switch y cambios de política.
  - E1: hosts, detalle con línea de tiempo y score, incidentes, etiqueta `protegido`, allowlist, tokens.
  - E2: aprobaciones, liberar, kill switch, reportes.
- **Mobile** (Expo dev build, no Expo Go): login + TOTP, después registro del dispositivo:
  - Par de claves P-256 en Secure Enclave/Keystore con biometría obligatoria. Librería nativa a elegir, por ejemplo `react-native-biometrics` [NV]. Fallback: `expo-secure-store` con `requireAuthentication`, que existe [V] pero no firma dentro del hardware.
  - Token push nativo con `getDevicePushTokenAsync` [V].
- **Push directo**: FCM HTTP v1 (Android) y APNs con clave .p8 (iOS) desde el worker [V que Expo documenta este camino]. El push lleva solo `approval_id` y un texto genérico.
- **Challenge**: nonce de 32 bytes, un solo uso, TTL 120 s, emitido al abrir la aprobación. Se firma con ECDSA P-256/SHA-256:
  `shield-approval-v1\n<approval_id>\n<incident_id>\n<host_id>\n<action>\n<decision>\n<nonce>\n<expires_at>`
  El servidor verifica firma con la clave del dispositivo, rol, tenant, nonce sin usar (UPDATE atómico), TTL y dispositivo no revocado.
- **Escalamiento (S4)**: `approvals.escalate_at = creado + N min` (default 10). El worker hace poll; al vencer, push al contacto secundario y banner en la web, y se repite cada N min. Nunca aísla por timeout. Si mientras tanto el score llega a Critical, decide el agente según §4.4.
- **Anti-fatiga**: el detalle muestra host, si es `protegido` y el impacto. Nada se aprueba desde el botón de la notificación.

## 8. Reporte de incidente

1. **Plantilla (siempre)**: al pasar a `contained` o a Critical, `jobs.report` arma con `text/template` un Markdown + JSON: host, horarios, curva del score, principales señales, acciones, estado y checklist de próximos pasos. Meta: ≤ 60 s, sin LLM.
2. **Narrativa (opcional, apagada por defecto)**: solo si `LLM_ENABLED=true`, `tenants.llm_optin=true` y hay API key.
   - **Entrada** armada por código desde una lista blanca de campos: tipos de señal, conteos, tiempos, nombre base de la imagen, score, acciones. Sin contenido de archivos ni usuarios; rutas reducidas a extensión y profundidad (S5). Strings truncados a 200 caracteres, sin caracteres de control, dentro de `<untrusted_data>...</untrusted_data>`, con la instrucción fija de tratarlos como datos.
   - **Llamada**: Go SDK `github.com/anthropics/anthropic-sdk-go`, modelo `CLAUDE_MODEL` (default `claude-opus-5-5`, el recomendado hoy [V]), sin tools. `output_config.format` con JSON Schema `{summary, timeline[], next_steps[], caveats}` y `additionalProperties:false` [V requerido]. No se manda `thinking: disabled`: en Opus 5.5 el thinking adaptativo está siempre activo [V].
   - **Validación**: largos y cantidades se validan localmente porque la API no aplica `maxLength` [V]. Se revisa `stop_reason` antes de leer el contenido.
   - **Falla**: timeout de 60 s y 1 reintento. Si falla, queda el reporte de plantilla con "narrativa no disponible".
   - **Render**: texto escapado, rotulado "Generado por IA". Los hechos duros (hosts, hashes, horarios) los pone la plantilla, nunca el modelo.

## 9. Diagramas de secuencia

### 9.1 Canario, score y aislamiento (con y sin servidor)

```mermaid
sequenceDiagram
    autonumber
    participant R as Proceso malicioso
    participant F as Archivo canario
    participant S as Sensor ETW/canario
    participant E as Motor de score
    participant D as Decisor (política en caché)
    participant X as Ejecutor
    participant W as WFP (BFE)
    participant O as Outbox local
    participant SV as Servidor (NATS/API)
    R->>F: escribe o renombra el canario
    F-->>S: evento Kernel-File con PID y ruta
    S->>E: Signal canary_modified (PID, imagen)
    E->>E: allowlist por hash/firmante: no. score = 100
    E->>D: Assessment Critical
    D->>D: modo enforce, auto_enabled, host no protegido, sin kill switch
    Note over D: en sombra solo registra "habría hecho" y termina acá
    D->>X: acciones kill, smb_cut, isolate_full
    X->>R: TerminateProcess del árbol
    X->>W: etapa 1: block SMB 445/139 + reset de sesiones
    X->>W: etapa 2: block-all + permits (agente a IPs del servidor:443, loopback, DHCP)
    X->>O: decisión y acciones a auditoría local
    alt servidor alcanzable
        O->>SV: evt decision y evt response (wss + mTLS)
        SV->>SV: abre incidente, reporte por plantilla, push a approvers
    else servidor no alcanzable
        O->>O: encola, rige la política en caché
        Note over X,W: el aislamiento ya está aplicado y no depende del servidor
        O->>SV: al reconectar envía todo (dedupe por Nats-Msg-Id)
    end
    Note over R,W: meta E1 p95 ≤ 2 s hasta Critical. Meta E2 p95 ≤ 5 s hasta aislamiento efectivo
```

### 9.2 High, aprobación móvil y aislamiento

```mermaid
sequenceDiagram
    autonumber
    participant A as Agente
    participant API as API/ingest
    participant DB as Postgres
    participant WK as Worker
    participant P as FCM/APNs
    participant M as App del approver
    participant M2 as Contacto secundario
    A->>API: evt decision High (score 70 a 89)
    API->>DB: incidente + approval con escalate_at = ahora + 10 min
    API->>WK: jobs.push
    WK->>P: push genérico con approval_id
    P-->>M: notificación
    opt nadie responde en 10 min
        WK->>DB: poll de escalamientos vencidos
        WK->>P: push al contacto secundario
        P-->>M2: notificación
        Note over WK: nunca aísla por timeout (S4), sigue alertando
    end
    M->>API: sesión válida, GET approval y POST challenge
    API->>DB: nonce de 32 bytes, TTL 120 s, un solo uso
    API-->>M: approval, incidente, host, acción, nonce, vencimiento
    M->>M: biometría desbloquea la clave P-256 y firma el payload canónico
    M->>API: POST decision con firma y device_id
    API->>DB: verifica firma, rol, tenant, nonce sin usar, TTL. Marca usado. Auditoría
    alt aprobado
        API->>DB: comando isolate firmado (Ed25519 del tenant)
        API->>A: cmd nudge
        A->>API: rpc.cmd.pending
        API-->>A: sobre firmado
        A->>A: verifica firma, seq, vencimiento y tenant
        A->>A: etapa 1 SMB y etapa 2 aislamiento total (WFP)
        A->>API: evt response isolated
    else rechazado
        API->>DB: incidente false_positive y sugerencia de allowlist
    end
```

### 9.3 Kill switch con hosts aislados

```mermaid
sequenceDiagram
    autonumber
    participant OP as Owner (web)
    participant API as API
    participant DB as Postgres
    participant N as NATS
    participant A1 as Agente aislado
    participant A2 as Agente sano
    OP->>API: POST killswitch (scope tenant, motivo) + TOTP
    API->>DB: killswitch_epoch + 1, auditoría
    API->>N: ctl.broadcast firmado en la cuenta del tenant
    N-->>A1: ctl.broadcast (llega por el permit F3)
    N-->>A2: ctl.broadcast
    A1->>A1: verifica firma, modo efectivo = sombra
    Note over A1: los filtros WFP SIGUEN. El kill switch no libera
    A2->>A2: verifica firma, modo efectivo = sombra
    opt el push no llegó
        A2->>API: heartbeat (cada 15 s)
        API-->>A2: killswitch_epoch nuevo, pide el estado firmado
    end
    A1->>API: heartbeat con epoch aplicado
    A2->>API: heartbeat con epoch aplicado
    API->>DB: marca confirmados, alerta los que no confirman en 60 s
    OP->>API: liberar A1 (rol approver + TOTP)
    API->>A1: nudge, después comando release firmado
    A1->>A1: borra los filtros del proveedor, estado none
    A1->>API: evt response released
```

### 9.4 Enrolamiento

```mermaid
sequenceDiagram
    autonumber
    participant I as Instalador MSI
    participant A as ShieldAgent
    participant API as api (vía Caddy, app.dom)
    participant DB as Postgres
    participant N as NATS (agents.dom)
    I->>A: SERVER_URL, ENROLL_TOKEN, SERVER_CA_PIN opcional
    A->>A: genera clave P-256 (TLS) y nkey, arma CSR, cifra con DPAPI
    A->>API: POST agent/enroll con token, CSR, nkey pública y datos del host
    API->>DB: consume el token (UPDATE atómico de used_at), crea el host
    API->>API: firma cert de 30 días, JWT de usuario NATS y política
    API-->>A: cert, cadena CA, agents_url, server_ips, JWT, clave del tenant, política firmada, secreto break-glass
    A->>A: verifica la política, guarda todo, borra el token
    A->>N: conecta por wss con mTLS + JWT
    A->>N: primer heartbeat
    N-->>A: policy_version y killswitch_epoch
```

## 10. Falsos positivos y abuso: mitigación por acción

| Acción | Disparador | Mitigaciones |
|---|---|---|
| Matar proceso | Critical con PID atribuido | allowlist por hash/firmante; procesos críticos excluidos; sin atribución no se mata; sombra 2 a 4 semanas; `auto_enabled` apagado por defecto; kill switch; auditoría |
| Corte de SMB saliente | Critical | lo anterior + reversible con `release` firmado o break-glass. En `protegido` es la única acción de red automática (S3) |
| Aislamiento total | Critical en host no protegido | tope por tipo (corroboración obligatoria salvo canario); histéresis; `protegido` nunca automático; permit de gestión; liberación firmada y break-glass; kill switch ≤ 60 s |
| Bloqueo SMB entrante de una IP | canario de share modificado por System | solo esa IP; el file server nunca se aísla por esto; alerta inmediata; liberación firmada |
| Coincidencia de hash del feed | `intel_hash_match` | solo suma al score (tope 0.85: sola da High); bundle firmado; la allowlist la anula |
| Escalamiento | High sin respuesta | solo notifica, nunca aísla (S4) |
| Push de política | cambio humano | versionada, firmada, diff previo, re-auth TOTP, rollback con versión nueva, guardrails del agente (§18.2) |
| Política que reduce protección (allowlist, umbrales, pesos, canarios, modo, `protegido`, `mgmt_ips`) | humano, posible sesión robada | cuatro ojos con TOTP de ambos (§18.1); guardrails del agente; auditoría local en cada agente; aviso fuera de banda (E2) |
| Kill switch y liberación | humano, emergencia | una persona + TOTP; auditoría; aviso fuera de banda a todos los owners (E2, §18.3) |
| Orden firmada por un servidor comprometido | atacante con la clave del tenant | guardrails embebidos (rechazo completo + auditoría local); break-glass con sobre de recuperación offline; re-enrolamiento por runbook (§18.9) |

## 11. Decisiones de arquitectura (ADR)

| # | Decisión | Alternativas descartadas | Por qué |
|---|---|---|---|
| 01 | Agente Go, hexagonal, dominio puro | Rust; lógica dentro de adaptadores | Equipo chico, un lenguaje con el servidor; el score se testea en CI Linux sin VM |
| 02 | ETW: wrapper propio mínimo sin CGO (`x/sys/windows` + `syscall.NewCallback`), tomando ideas de `bi-zone/etw` (MIT) | `bi-zone/etw` [V MIT, pide CGO + mingw, último publish 2021]; `0xrawsec/golang-etw` [V puro Go pero GPL-3.0 en v1.6.x] | Sin CGO = cross-compile simple; nada GPL en lo que se vende; las librerías están quietas. Costo estimado: 600 a 900 líneas propias |
| 03 | WFP con `github.com/tailscale/wf`, versión fijada y encapsulada en `adapters/windows/wfp` | `netsh advfirewall`; syscalls propias | [V] BSD-3, activo (pseudo-versión del 2026-12-08); soporta proveedor, sublayer, persistente, boot-time, app-id. Riesgo: API inestable |
| 04 | Canal NATS por WebSocket en 443 con mTLS en Caddy | NATS TCP 4222 con mTLS en NATS; HTTPS + long-poll | 443 pasa los firewalls de PyMEs; NATS da reconexión, dedupe y cuentas por tenant. [NV] wss en `nats.go` a través de Caddy; fallback documentado: TCP 4222 |
| 05 | Multi-tenant: RLS forzada + `set_config` local + cuenta NATS por tenant | DB o esquema por tenant | Supuesto S1; barato para menos de 100 hosts; migrable a DB dedicada |
| 06 | Firmas: Ed25519 por tenant (política, comandos, kill switch), Ed25519 de plataforma (intel), P-256 en el móvil | Confiar solo en mTLS; HMAC compartido | La caché del agente se verifica offline sin confiar en el disco; Secure Enclave solo maneja P-256 [NV] |
| 07 | Noisy-OR con decaimiento y tope por tipo | Suma lineal con clamp; reglas fijas | Señales independientes suman sin pasar de 100; el tope obliga a corroborar y baja FP |
| 08 | Un OpenAPI 3.0.3 como fuente única de tipos (REST + eventos en JSON) | Protobuf/gRPC; JSON Schema suelto | Un generador por lenguaje; web y mobile ya usan REST; JSON alcanza para el volumen del MVP |
| 09 | Push directo FCM/APNs con tokens nativos | Servicio push de Expo | El exploration pide no depender de un relay para algo crítico; Expo lo soporta [V]. Costo: manejar credenciales de Apple y Firebase |
| 10 | Reporte por plantilla primero; LLM asíncrono y opcional | LLM síncrono | Regla del proyecto: sin LLM en el camino caliente; reporte ≤ 60 s garantizado |
| 11 | Un binario `shieldd` con subcomandos (tres servicios de Windows o una imagen en la alternativa Linux) | Microservicios separados | Menos piezas en un solo servidor; se separan si hace falta |
| 12 | Caddy como proxy TLS | nginx, Traefik | ACME automático y client auth por host (SNI) con config corta [NV licencia Apache-2.0] |
| 13 | Estado local del agente en bbolt | Archivos JSON; SQLite | Transacciones para outbox y estado de aislamiento, puro Go [NV licencia MIT] |
| 14 | Comandos por pull (nudge + heartbeat), no stream durable por agente | Consumidor JetStream por agente | Postgres es la verdad; un agente offline nunca pierde un `release`; menos config de NATS |
| 15 | Cuatro ojos en el servidor + guardrails embebidos en el agente (`contracts/policyguard`) | Solo cuatro ojos; firma multi-parte verificada en el agente | El servidor tiene la clave del tenant: si cae, solo lo que vive en el binario del agente sigue en pie. La firma multi-parte es más fuerte pero exige PKI de usuarios: queda como candidato |
| 16 | Sin actualización remota del agente en el MVP | Auto-update firmado desde el servidor | Un canal de actualización es ejecución como SYSTEM en toda la flota para quien controle el servidor |
| 17 | Secretos por archivo (variables `*_FILE`): ACL por SID en Windows, Docker secrets en la alternativa Linux | Valores en `.env` o en el entorno del servicio | El entorno se copia, se comparte y se ve en el registro del servicio o en `docker inspect`; un archivo con ACL mínima no |
| 18 | Plano de control nativo en Windows Server: servicios del SCM con cuenta virtual por proceso (§19.1) | Contenedores Windows; WSL2 o Linux en Hyper-V; Docker Desktop | Requisito del product owner: nada de Linux. Los contenedores Windows no corren nuestras imágenes Linux y aíslan poco con aislamiento de proceso; WSL2 es Linux. Costo: más endurecimiento del host y más operación |
| 19 | Consola como export estático de Next.js servido por Caddy, CSP por hashes en build + `strict-dynamic` (§19.6) | Node.js como servicio con nonce por request | Sin runtime de Node en el servidor; la CSP sigue sin `unsafe-inline` ni `unsafe-eval`. Costo: sin rutas dinámicas con ID en el path y un paso de build propio |
| 20 | Caddy a la API por mTLS en loopback (§19.5) | Confiar en `127.0.0.1` como en la red interna de compose | En Windows cualquier proceso local llega a loopback; sin esto podría falsificar `X-Client-Cert-Sha256` y `X-Forwarded-For` |
| 21 | Secretos en reposo: ACL + BitLocker, sin DPAPI (§19.4) | DPAPI de máquina sobre cada archivo | DPAPI de máquina lo descifra cualquier proceso local que pueda leer el archivo (lo que ya frena la ACL), ata el backup a ese hardware y suma un segundo formato a la rotación de 1.13b |

## 12. Interfaces y contratos

```go
// agent/internal/ports
type SignalSource interface { Run(ctx context.Context, out chan<- domain.Signal) error }
type Isolator interface {
    CutSMB(ctx context.Context, r domain.IsolationRequest) error
    IsolateFull(ctx context.Context, r domain.IsolationRequest) error
    Release(ctx context.Context, c domain.VerifiedCommand) error
    State(ctx context.Context) (domain.IsolationState, error)
}
type ProcessKiller interface { KillTree(ctx context.Context, pid uint32, reason string) error }
type PolicyStore   interface { Current() domain.Policy; Apply(envelope []byte) error }
type EventSink     interface { Publish(ctx context.Context, e domain.AgentEvent) error } // respaldado por outbox
type Clock         interface { Now() time.Time }

// agent/internal/domain (puro, sin I/O)
func (e *Engine) Observe(s Signal, now time.Time) Assessment
func Decide(a Assessment, p Policy, h HostProfile, ks KillSwitch) []Action
```

`contracts/openapi/shield.v1.yaml` (OpenAPI 3.0.3) define el REST y, en `components/schemas`, los eventos NATS (`AgentEvent`, `Signal`, `Decision`, `Heartbeat`, `SignedEnvelope`, `Policy`). Go con `oapi-codegen` y TS con `openapi-typescript` [NV licencias]. El CI falla si el código generado difiere del commiteado.

## 13. Cambios de archivos

| Path | Acción | Qué |
|---|---|---|
| `go.work`, `pnpm-workspace.yaml`, `package.json` | Create | workspaces Go y TS |
| `contracts/openapi/shield.v1.yaml`, `contracts/gen/{go,ts}/` | Create | fuente única de tipos y código generado |
| `agent/go.mod`, `agent/cmd/{shield-agent,shield-watchdog}/` | Create | servicios Windows y CLI |
| `agent/internal/{domain,app,ports}/` | Create | score, decisión, política, pipeline |
| `agent/internal/adapters/windows/{etw,wfp,evtlog,canary,vss,proc,svc}/` | Create | adaptadores Windows |
| `agent/internal/adapters/{natsx,store,fake}/` | Create | canal, bbolt, dobles de test |
| `agent/packaging/msi/`, `agent/testdata/traces/` | Create | instalador y trazas de replay |
| `server/go.mod`, `server/cmd/shieldd/`, `server/internal/{domain,app,ports,adapters}/` | Create | plano de control |
| `server/migrations/` | Create | esquema, particiones, RLS, roles |
| `web/`, `mobile/` | Create | Next.js y Expo |
| `contracts/policyguard/` | Create | límites seguros y clasificación de reducciones, compartido por agente y servidor (§18.2) |
| `tools/ransim/` (con su `go.mod`), `lab/` | Create | simulador y escenarios de laboratorio (§18.8) |
| `deploy/{docker-compose.yml,docker-compose.dev.yml,.env.example}`, `deploy/{caddy,nats}/` | Create | despliegue alternativo Linux; secretos por `*_FILE`; restricción opcional de la consola en Caddy |
| `deploy/windows/` (`Install-Shield.ps1`, `Shield.Install.psm1`, `versions.json`, `secrets-acl.json`, `caddy/Caddyfile`, `nats/nats.conf`, `backup/Backup-Shield.ps1`, `Test-ShieldDeployment.ps1`, `tests/*.Tests.ps1`) | Create | despliegue de referencia en Windows Server (§19) |
| `server/cmd/shieldd/service_windows.go`, `server/internal/app/{perms_windows.go,eventlog_windows.go,envfile.go,defaults_windows.go}` | Create/Modify | modo servicio, Event Log, `--env-file`, chequeo de ACL (hoy `perms_windows.go` es un no-op), rutas por defecto |
| `web/next.config.ts`, `web/scripts/csp-from-export.mjs`, `web/src/proxy.ts` | Modify/Create/Delete | `output: 'export'`, CSP por hashes en build; el proxy con nonce se borra (§19.6) |
| `.github/workflows/windows-deploy.yml` | Create | Pester, PSScriptAnalyzer, modo validación y humo de instalación completa en `windows-latest` |
| `docs/install.md`, `docs/runbooks/{pilot,rollback,break-glass,restore}.md` | Create | guías en español; `install.md` incluye los requisitos de red del cliente (§2) |
| `docs/runbooks/{platform-compromise,secrets}.md` | Create | compromiso de plataforma; rotación y backup cifrado de secretos (§18.5, §18.9) |
| `docs/security/threat-model.md`, `SECURITY.md` | Create | modelo de amenazas STRIDE y política de divulgación |
| `.github/workflows/ci.yml` | Create | CI: ubuntu (server, dominio, web, mobile) + windows (agente) + jobs de seguridad (§18.7) |
| `.github/workflows/release.yml`, `.github/dependabot.yml` | Create | release con SBOM; Dependabot (§18.7) |
| `.gitignore` | Modify | agregar `*.nk`, `*.creds` (seeds y creds de NATS), `*.p8` (clave APNs), `*service-account*.json` (FCM) |
| `README.md` | Modify | estructura del monorepo |

Nota del repo: `.gitignore` ignora `*.crt`, `*.key` y `*.pem`, así que los certificados de test se generan en el propio test (`crypto/x509`) y los de dev con `shieldd pki init --dev`. Nunca se commitean.

## 14. Estrategia de testing

| Módulo | Unit | Integración | E2E / laboratorio |
|---|---|---|---|
| `agent` dominio y app | Table-driven: score, decaimiento, topes, histéresis; `Decide` para cada combinación nivel × protegido × modo × kill switch; firmas y anti-replay. Replay de `testdata/traces/*.jsonl`: benignas (backup, Windows Update, compilación, extracción 7-Zip, sync de OneDrive) y maliciosas (ransim) | n/a | tasa de FP del replay como gate de CI |
| `agent` adaptadores Windows | pipeline con `adapters/fake` | Tag `integration` en runner Windows con admin: sesión ETW real, canario real, WFP con sesión DINÁMICA y GUID de proveedor de test (si el test muere, los filtros desaparecen solos) | VM Hyper-V con checkpoint: persistencia tras reinicio y kill del agente, corte de SMB abierto, canal vivo, break-glass, CPU y RAM |
| `server` dominio y app | máquina de estados de incidentes, aprobaciones (nonce, TTL, rol), sobres firmados, versionado de política | testcontainers-go: Postgres real (migraciones + test RLS que recorre el catálogo y prueba lecturas y escrituras cruzadas) y NATS real (permisos por subject, dedupe) | escenario completo sobre compose |
| `server` en Windows | ACL de secretos (SDDL en memoria), handler del SCM con SCM falso, `--env-file`, Event Log | servicio real con cuenta virtual y recuperación (tag `integration`, `windows-latest`, admin) | humo de instalación completa en `windows-latest` (§19.9) |
| `deploy/windows` | Pester 5 con mocks: hashes, idempotencia, modo validación, ACL por SID | `-ValidateOnly` en CI | instalación, kill y reinicio, backup y restore, desinstalación en `windows-latest` |
| `contracts` | n/a | CI regenera y compara | n/a |
| `web` | Vitest + Testing Library | contra mock generado del OpenAPI | Playwright contra compose dev |
| `mobile` | Jest (`jest-expo`): challenge, payload canónico, firma con clave fake | n/a | manual en dispositivo real (la biometría requiere hardware real [V]) |

Comandos (para habilitar strict TDD después en `openspec/config.yaml`):

| Qué | Comando |
|---|---|
| Unit del agente (cualquier SO) | `cd agent && go test ./internal/domain/... ./internal/app/...` |
| Agente completo (Windows) | `cd agent && go test ./...` |
| Integración Windows (admin) | `cd agent && go test -tags=integration ./internal/adapters/windows/...` |
| Unit del servidor | `cd server && go test ./...` |
| Integración del servidor (Docker) | `cd server && go test -tags=integration ./...` |
| Web | `pnpm --filter web test` y `pnpm --filter web test:e2e` |
| Mobile | `pnpm --filter mobile test` |
| Lint y tipos | `golangci-lint run ./...` en cada módulo Go, `pnpm -r lint`, `pnpm -r typecheck` |
| Laboratorio | `pwsh lab/Invoke-LabScenario.ps1 -Scenario ransim-basic` |

**Simulador `tools/ransim`** (propio; nunca muestras reales, que `.gitignore` ya bloquea):
- Corre solo si existen `C:\ransim-lab.marker` y `RANSIM_LAB=1`, y solo dentro de `C:\ransim\` (rechaza cualquier otra ruta).
- Crea N archivos, los cifra con AES-CTR y clave conocida (`ransim restore` revierte), renombra a `.ransim`, deja notas por carpeta y toca canarios de prueba. Perfiles de velocidad lento y rápido.
- `--sabotage` ejecuta el borrado real de shadow copies: solo en VM con checkpoint.
- Módulo y build tag aparte, nunca en el agente ni en el instalador (§18.8).

**Criterios del proposal y cómo se miden**:

| Criterio | Medición |
|---|---|
| Critical ≤ 2 s p95 desde el canario (E1) | timestamps del agente en 50 corridas de ransim |
| ≤ 1 Critical falso por 100 hosts/semana | `decisions` en sombra del piloto + replay benigno |
| CPU < 2 %, RAM < 150 MB | `typeperf` en VM durante uso normal y durante ransim |
| Evento en web ≤ 10 s; RLS | Playwright con reloj del evento; test RLS de integración |
| Servidor en < 30 min | ensayo cronometrado en un Windows Server 2022 o 2025 limpio siguiendo `docs/install.md` con el instalador |
| Aislamiento ≤ 5 s p95, sobrevive reinicio y kill (E2) | escenario de laboratorio con checkpoint |
| Reporte ≤ 60 s sin LLM | test de integración del worker con `LLM_ENABLED=false` |
| Hash del feed en ≤ 24 h | test con bundle de prueba firmado y cron acelerado |

## 15. Rollout y cortes para PRs

- **Flags**: `tenants.mode=shadow` (default), `auto_response_enabled=false`, `FEED_ENABLED=false`, `LLM_ENABLED=false`. En E1 el servidor rechaza activar la auto-respuesta.
- **Pasaje a enforce (E2)**: por tenant, después de 2 a 4 semanas en sombra y con el criterio de FP cumplido. Primero hosts no críticos.
- **Costuras para PRs de ≤ 400 líneas** (orden sugerido; `sdd-tasks` lo afina): contratos + generación; esqueleto de `shieldd` + migraciones base; RLS + su test; PKI + enrolamiento; emisor de JWT NATS; esqueleto del servicio agente + bbolt; score puro; `Decide` puro; wrapper ETW; cada sensor por separado; outbox + canal; vistas web de a una; WFP etapa 1; WFP etapa 2 + reconciliación; break-glass; kill switch; mobile; feed; reporte; narrativa. Cada PR trae sus tests y se revierte solo.
- **Rollback**: el del proposal. Además: desinstalar el agente borra los filtros del proveedor propio. En el servidor Windows, el upgrade guarda los binarios anteriores y corre un backup antes de migrar: volver atrás = binarios previos + restore de ese backup (§19.7). En la alternativa Linux, `docker compose down` + restore.

## 16. Ítems verificados / sin verificar

Los ítems del despliegue en Windows (SCM, NATS, Caddy, PostgreSQL, CSP del export estático) están en §19.10.

Verificados hoy [V]:

| Ítem | Resultado | Fuente |
|---|---|---|
| WFP en Go | `github.com/tailscale/wf`: BSD-3, usado en producción por Tailscale, "API stability is not guaranteed", pseudo-versión publicada 2026-12-08. Tiene `AddProvider`, `AddSublayer`, `Rule.Persistent`, `Rule.BootTime`, `FieldALEAppID`, `FieldIPRemoteAddress`, `FieldIPRemotePort`, `Options.Dynamic`. Sin API de transacciones explícita | github.com/tailscale/wf, pkg.go.dev/github.com/tailscale/wf |
| ETW en Go | `bi-zone/etw`: MIT, requiere CGO + mingw, publicado 2021-05-19, sin tags. `0xrawsec/golang-etw`: puro Go, v1.6.2 (2022-09-22) GPL-3.0 (v1.3.0 era Apache-2.0) | pkg.go.dev de ambos |
| abuse.ch | Auth-Key obligatoria (gratuita, auth.abuse.ch) desde 2025-06-30. API `POST https://mb-api.abuse.ch/api/v1/`; `get_taginfo` y `get_siginfo` con `limit` máximo 1000; `get_recent` (60 min o últimos 100). Export `recent.csv` de 48 h cada 5 min, también con Auth-Key. Terms: uso comercial "may require a paid subscription" vía Spamhaus; el FAQ dice CC0 (conflicto) | bazaar.abuse.ch/api, bazaar.abuse.ch/export, abuse.ch/blog/community-first, abuse.ch/terms-of-use |
| Modelo Claude | Default recomendado hoy: Claude Opus 5.5, `claude-opus-5-5` (USD 4 / 20 por MTok, thinking adaptativo siempre activo). También Sonnet 5.5, Haiku 5.5, Fable 5.2. Structured outputs soportado en los tres 5.5, exige `additionalProperties:false`, la API no aplica `maxLength` | platform.claude.com/docs (models overview, structured outputs) |
| Expo push | `getDevicePushTokenAsync` da token nativo FCM (Android) o APNs (iOS) para enviar directo; Expo documenta el envío propio por FCM v1 y APNs | docs.expo.dev/push-notifications |
| NATS | Sigue Apache-2.0 dentro de CNCF tras el acuerdo del 2025-05-01; Synadia abandonó el plan BSL | cncf.io (anuncio 2025-05-01), synadia.com/blog |
| Defender | Canal `Microsoft-Windows-Windows Defender/Operational`: CFA 1123 bloqueado, 1124 auditado, 1127/1128 sectores, 5007 cambio de configuración. CFA exige Defender en modo activo + protección en tiempo real y viene apagado. 1116/1117 y 5001 confirmados por fuentes secundarias consistentes | learn.microsoft.com (controlled folder access, monitor) |
| ETW Kernel-File | GUID {EDD08927-9CC4-4E65-B970-C2560FB5C289} | winevt-kb, Velociraptor docs |

Sin verificar [NV]:
- GUID y campos de `Microsoft-Windows-Kernel-Process`; keywords e IDs de eventos de Kernel-File; latencia real con `FlushTimer` 1 s; costo de CPU de Kernel-File dentro del 2 %.
- WFP: interacción boot-time / persistente, reautorización de flujos existentes, "permit duro" limpiando el derecho de acción, `SetTcpEntry` (sin equivalente IPv6).
- `nats.go` por WebSocket a través de Caddy; configuración del resolver en modo operador (o auth callout).
- Existencia del tag `ransomware` en `get_taginfo` y columnas exactas de `recent.csv`.
- Librería Expo para firma P-256 en hardware con biometría; que Secure Enclave solo maneje P-256.
- Licencias de pgx, chi, goose, bbolt, oapi-codegen, openapi-typescript, Caddy, testcontainers-go, WiX.
- Eventos SCM 7036/7040/7045 y log SMBServer para atribuir IP cliente; Expo dentro de un workspace pnpm.
- Detección de raíces de sincronización: `SyncRootManager` de la Cloud Files API, cuentas de OneDrive en el registro, `info.json` de Dropbox, unidad virtual de Google Drive.
- Planes de GitHub (dato del CISO): branch protection en repos privados exige Pro o Team; CodeQL y secret scanning en repos privados exigen los productos pagos de seguridad de GitHub.

## 17. Preguntas abiertas

- [x] **Licencia de abuse.ch para uso comercial**: decidido (CISO B). Feed apagado por defecto; confirmación escrita de abuse.ch/Spamhaus como precondición para habilitarlo en un tenant pago (§6).
- [x] **Salida de red del piloto**: decidido (CISO C). Prerrequisito del cliente: 443 a `agents.<dom>` sin inspección TLS y DNS estable (§2).
- [ ] **IP pública estable** para `agents.<dom>` (el permit WFP depende de ella).
- [x] **OneDrive Known Folder Move**: decidido (CISO D). Nunca canarios en carpetas sincronizadas (§4.2).
- [ ] **Tokens para despliegue masivo**: confirmar que un lote de tokens de un solo uso alcanza (versus un token multi-uso).
- [ ] **Biometría en mobile**: elegir la librería nativa de firma en hardware antes de la tarea de mobile.

## 18. Seguridad del producto

Decisiones del CISO del 2026-12-08. Modelo de amenazas en `docs/security/threat-model.md`. Principio del CISO: "cada control viaja con la capacidad que protege". E1 es solo sombra (el agente no aísla, mata ni contiene), así que las amenazas de plataforma convertida en arma se activan en E2 y sus controles específicos entran con E2. Premisa: el plano de control es un objetivo de alto valor; la amenaza principal es usarlo para apagar la protección de toda la flota o para aislar todos los hosts.

| Control | Contra qué | Entrega |
|---|---|---|
| Una persona + TOTP + auditoría para allowlist y `protegido` (§18.1) | cambios en sombra: solo mueven lo que "habría" pasado | E1 |
| Cuatro ojos y clasificador de reducciones (§18.1) | sesión robada, insider | E2 |
| Guardrails del agente: límites numéricos, canarios, allowlist (§18.2) | servidor comprometido | E1 |
| Guardrails del agente: `mgmt_ips`, `server_ips`, reducciones aceptadas (§18.2) | servidor comprometido | E2 |
| Aviso fuera de banda (§18.3) | sesión robada que nadie ve | E2 |
| TOTP para todos, bloqueo, consola restringible (§18.4) | robo de credenciales | E1 |
| Secretos por archivo (§18.5) | robo de la master key | E1 |
| Sin auto-update remoto (§18.6) | ejecución remota en la flota | E1 |
| CI seguro (§18.7) | cadena de suministro | E1 |
| `ransim` aislado (§18.8) | simulador filtrado al producto | E1 |
| `SECURITY.md` y runbook de compromiso como documento (§18.9) | respuesta | E1 |
| Rotación de claves y simulacro de compromiso (§18.9) | respuesta | E2 |
| Evidencia local para `isolate` (C1, §18.2) | servidor que aísla una flota sana | E2 |
| Copia externa de la auditoría (C5, §18.3) | RCE que reescribe la auditoría | E2 |

### 18.1 Cuatro ojos

Qué reduce protección. Lo calcula `policyguard.Classify(vigente, nueva)`, la misma función en servidor y agente:

| Cambio | ¿Reduce? |
|---|---|
| Alta o ampliación de allowlist | Sí |
| Subir High o Critical; bajar severidad, confianza o tope; acortar `H` o `W` | Sí |
| Quitar ubicaciones de canarios (apagarlos del todo lo rechaza el agente) | Sí |
| `mode` de enforce a shadow; `response.auto_enabled` a false | Sí |
| Marcar un host `protegido` (apaga su aislamiento total automático) | Sí |
| Agregar `mgmt_ips` (abre un hueco en el aislamiento) | Sí |
| Lo contrario de todo lo anterior | No: una persona + TOTP |
| Kill switch, liberación | Emergencia: una persona + TOTP + aviso fuera de banda |

```mermaid
sequenceDiagram
    autonumber
    participant U1 as Solicitante (web)
    participant API as API
    participant DB as Postgres
    participant WK as Worker
    participant U2 as Aprobador (web)
    participant A as Agente
    U1->>API: PUT política (diff) + re-auth TOTP
    API->>API: policyguard.Validate y Classify: hay reducciones
    API->>DB: pedido pending (base_version, diff_hash, vence en 24 h). Auditoría
    API-->>U1: "pendiente de segunda aprobación". Nada firmado
    API->>WK: avisar a approvers y owners (banner, email en E2)
    U2->>API: GET pedido con el diff y las reducciones resaltadas
    U2->>API: POST aprobar + re-auth TOTP
    API->>DB: U2 distinto de U1, rol approver u owner, mismo tenant, pending, base_version vigente, diff_hash igual. Marca usado (UPDATE atómico)
    alt todo verifica
        API->>API: firma la versión N+1 (Ed25519 del tenant) con change.requested_by y change.approved_by
        API->>DB: guarda la versión. Auditoría con ambos actores
        API->>A: ctl.broadcast (policy_version)
        API->>WK: jobs.mail a todos los owners (E2)
        A->>API: rpc.policy.get
        API-->>A: sobre firmado
        A->>A: firma, seq, tenant. policyguard.Validate con límites embebidos
        alt dentro de los límites
            A->>A: aplica. Classify contra su vigente: reducción a la auditoría local
            A->>API: evt audit policy_reduction_applied + heartbeat con la versión
        else fuera de los límites
            A->>A: rechaza entera, sigue con la vigente, auditoría local
            A->>API: evt audit policy_rejected_guardrail
            API->>DB: alerta de prioridad alta (posible compromiso o bug)
        end
    else falla alguna verificación
        API->>DB: rechazo auditado. Si cambió la versión base: status stale
    end
```

- **Entrega**: en E1 (sombra) allowlist y `protegido` los cambia una persona con TOTP, auditada (`SinglePersonGate`); en E2 entra `FourEyesGate` y `policyguard.Classify`, y el servidor exige `FOUR_EYES_ENFORCED=true` para permitir `auto_response_enabled`.
- El pedido se ata a `base_version` + `diff_hash` y se usa una sola vez. Si se publica otra versión antes, queda `stale` y se rehace.
- Quien pide: owner, o analyst desde "falso positivo, agregar a allowlist". Quien aprueba: approver u owner, distinto. Los dos con re-auth TOTP.
- Un tenant necesita al menos dos usuarios elegibles para reducir protección. El segundo puede ser el dueño del negocio o un operador del proveedor dado de alta como approver del tenant. La web lo avisa en el onboarding. No hay atajo por `platform_admin`.
- Límite honesto: cuatro ojos vive en el servidor. Frena una sesión robada o un insider, NO a un servidor comprometido, que tiene la clave del tenant. Para eso está §18.2.

### 18.2 Guardrails del agente

`contracts/policyguard` (Go, solo stdlib) tiene los límites y dos funciones puras: `Validate(Policy) []Violation` y `Classify(old, new Policy) []Reduction`. Los límites se compilan en el binario del agente: el servidor no los puede cambiar, y cambiarlos exige un instalador nuevo (§18.6). El servidor usa el mismo paquete para avisar en la web antes de firmar.

| Regla | El agente rechaza la política entera si... |
|---|---|
| Canarios | `canaries.enabled=false` o la lista de ubicaciones queda vacía. El disparo directo del canario (score 100) no es configurable por política |
| Allowlist | hay ítems sin SHA-256 ni firmante verificado (en especial rutas en `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `Downloads` o el perfil), o firmante o hash comodín o vacío |
| Umbrales | High fuera de 60 a 85, Critical fuera de 85 a 98, o Critical menos High menor a 10 |
| Topes por tipo | algún tope (salvo canario) × 100 ≥ Critical: una sola señal ruidosa no puede llegar a Critical (corroboración, §4.3) |
| Decaimiento | `H` fuera de 15 a 300 s o `W` fuera de 60 a 900 s |
| `mgmt_ips`, `server_ips` | prefijos más amplios que /24 (IPv4) o /64 (IPv6), o más de 16 entradas |

- **Rechazo**: conserva la vigente, auditoría local `policy_rejected_guardrail` con la regla violada y reporte por `evt.<agent>.audit`. Al cargar de la caché sigue el mismo camino que una firma inválida (§4.6).
- **Aceptación con reducciones**: auditoría local `policy_reduction_applied` con versión, resumen del diff y `change.requested_by/approved_by`. Ese dato es informativo: lo firma el servidor, no es barrera.
- Valores iniciales: son INICIALES (decisión del CISO) y se calibran con los datos de sombra antes de E2.
- **C1, evidencia local**: el agente ejecuta `isolate` y la contención parcial ordenados por el servidor solo si su propio score local llegó a Medium (>= 40) en las últimas 24 h (constantes embebidas, no configurables). Se guarda el máximo con hora en bbolt. Sin evidencia: rechazo, auditoría local y reporte. El aislamiento preventivo manual sin evidencia queda fuera del MVP (firewall del cliente). Se revisa junto con C2.
- Tests: table-driven por regla + fuzz de `Validate`.
- Límite honesto: un servidor comprometido puede allowlistear un SHA-256 exacto, activar el kill switch u ordenar `isolate` sin salir de los límites. Se detecta por la auditoría local y se responde con §18.9.

### 18.3 Aviso fuera de banda (E2)

- **Disparadores**: versión firmada con reducciones; kill switch de cualquier alcance; liberación; alta, baja o cambio de email de un owner (también a la dirección anterior, para que no se pueda desviar el aviso antes de actuar).
- **Destinatarios**: todos los owners activos del tenant, sin importar quién actuó. Kill switch global: owners de todos los tenants + `platform_admin`.
- **Contenido**: tenant, acción, actor, aprobador, hora, IP de origen, resumen del diff y un enlace genérico a la consola. Sin botones de acción ni tokens.
- **Transporte**: job `jobs.mail` del worker con el adaptador `mail` (SMTP con TLS obligatorio, variables `SMTP_*`). Reintentos con backoff durante 24 h; si falla, banner "aviso no entregado" y auditoría. La acción nunca espera al email. El mismo adaptador entrega el reporte de §8, que no tenía canal definido.
- Por qué E2: kill switch y liberación son de E2 y el canal SMTP entra con el reporte. En E1 (solo sombra) las reducciones quedan cubiertas por cuatro ojos y auditoría.
- **C3**: el registro de un dispositivo móvil también dispara el aviso a todos los owners.
- **Límite honesto**: detecta una sesión secuestrada; un servidor comprometido puede suprimir el email.
- **C5, copia externa de la auditoría (E2)**: job `jobs.auditship` copia cada entrada de `audit_log` a un bucket S3-compatible con Object Lock (objeto inmutable por lote, con `prev_hash`). Variables `AUDIT_OFFSITE_ENABLED` (apagada por defecto en el piloto) y credenciales por `*_FILE`. Una falla no bloquea la acción: reintenta y avisa "copia externa atrasada". Gate antes de vender: habilitada.

### 18.4 Autenticación y superficie de administración

- TOTP para todos los roles (§7). Límite de login por IP (10 intentos por minuto) y por cuenta (5 fallos seguidos de contraseña o TOTP bloquean 15 min). El bloqueo es temporal a propósito, para que no sirva como DoS contra los owners en pleno ataque; otro owner puede desbloquear. Todo se audita.
- Reset de TOTP: lo hace otro owner, auditado. Si el único owner pierde el TOTP, `platform_admin` lo resuelve por un procedimiento manual con verificación de identidad.
- **Consola restringible**: si `SHIELD_ADMIN_ALLOWED_CIDRS` tiene valor, Caddy aplica un matcher `remote_ip` a `app.<dom>` y responde 403 fuera de esas redes (oficina o VPN). Quedan afuera `/api/v1/agent/enroll` y `/api/v1/mobile/*` (la API móvil, login incluido, vive bajo ese prefijo justamente para esto), que tienen su propia autenticación. `agents.<dom>` no cambia.

### 18.5 Secretos

- Los valores secretos van solo por archivo, leídos con variables `*_FILE`. En Windows (referencia): `C:\ProgramData\Shield\secrets` con ACL por SID y sin herencia (§19.4). En la alternativa Linux: secrets de compose montados desde `deploy/secrets/` en `/run/secrets`, permisos `0400`. Los archivos de configuración (`.env`) llevan solo configuración no secreta.
- Con `SHIELD_ENV=production`, `shieldd` no arranca si encuentra `SHIELD_MASTER_KEY` como variable de entorno o un archivo secreto legible por otros, y nombra cuál.
- CA raíz fuera de línea (§5.4): `shieldd pki init` la exporta a un medio externo y la borra del servidor; el chequeo de salud advierte si la encuentra.
- Rotación documentada en `docs/runbooks/secrets.md`: master key (`shieldd secrets rotate-master` re-cifra todo; cada valor cifrado guarda la versión de la clave), contraseñas de base, claves de API y SMTP.
- Backup del directorio de secretos cifrado con `age` (clave privada fuera de línea) y fuera del servidor (§19.8).

### 18.6 Actualización del agente

- MVP: sin actualización remota. El agente no tiene comando `update` ni código que descargue y ejecute binarios.
- Actualizar = MSI firmado (OV/EV, S2) que distribuye el admin del cliente por GPO, Intune o a mano. El upgrade conserva `C:\ProgramData\RansomwareShield\` (identidad, política, outbox, estado WFP). El heartbeat reporta la versión y la web marca los agentes desactualizados.
- La clave de firma de código vive en un token o HSM; se firma en una estación dedicada o en un servicio de firma, nunca en una máquina de desarrollo.
- Futuro: actualización remota con firma verificada en el agente (Authenticode + manifiesto firmado con una clave que no esté en el servidor) y despliegue escalonado.

### 18.7 CI y cadena de suministro

Desde el primer PR. Herramientas CLI gratuitas porque CodeQL, secret scanning y branch protection en repos privados exigen planes pagos de GitHub [NV, dato del CISO].

| Control | Alcance | Falla el CI si... |
|---|---|---|
| `govulncheck` | cada módulo Go | hay una vulnerabilidad alcanzable |
| `gosec` | cada módulo Go | hay un hallazgo alto sin `#nosec` justificado |
| `gitleaks` (CLI) | diff del PR; historial completo una vez por semana | encuentra un secreto |
| `pnpm audit --audit-level high` | workspace TS | hay una dependencia alta o crítica |
| Fijación por SHA | todos los `uses:` | alguno no apunta a un SHA completo |
| `permissions` | cada workflow | n/a: `contents: read` por defecto; escritura solo en el job de release |
| Dependabot | `gomod`, `npm`, `github-actions`, `docker` | n/a: PRs semanales |
| `syft` | workflow de release | n/a: SBOM publicado con cada release |

- Sin branch protection: compensa la convención de mergear solo con CI en verde y revisión humana.

### 18.8 `ransim` aislado

- Módulo Go propio (`tools/ransim/go.mod`) con todo su código bajo `//go:build ransimlab`: un build normal no produce el simulador.
- Guardas de §14: `C:\ransim-lab.marker` + `RANSIM_LAB=1` + ruta dentro de `C:\ransim\`; si falta algo, sale sin tocar archivos. Reversible con la clave conocida (`ransim restore`).
- Nunca en el producto: el test de arquitectura falla si algo de `agent` o `server` depende de `tools/ransim`; el MSI se arma desde una lista explícita de archivos y el CI compara el contenido con esa lista; el release nunca compila con `-tags ransimlab` ni publica binarios de `ransim`.

### 18.9 Respuesta a compromiso y divulgación

- `SECURITY.md` en la raíz: reporte privado a `security@<dominio>` (marcador), plazos y alcance.
- `docs/runbooks/platform-compromise.md`, ensayado en laboratorio antes del primer cliente pago:
  1. Contener: kill switch si hace falta, restringir la consola (§18.4), cerrar sesiones y resetear credenciales.
  2. Clave de tenant comprometida: re-enrolar (instalador + token nuevo por GPO o Intune). Una rotación firmada con la clave vieja no sirve, porque el atacante también la tiene. La rotación de rutina, sin compromiso, usa un sobre nuevo `kind=key_rotation` firmado por la clave vigente.
  3. CA emisora: se emite otra desde la raíz offline. Sin compromiso, Caddy confía en las dos mientras los agentes renuevan; con compromiso, se saca la vieja de inmediato y se re-enrola.
  4. Raíz comprometida: re-enrolar toda la flota.
  5. Hosts aislados por el atacante: break-glass con el sobre de recuperación offline.
  6. Reconstruir desde un backup limpio, rotar secretos (§18.5) y revisar la auditoría local de los agentes.
- **Gates antes de vender** (no son código, ver `proposal.md`): pentest de terceros, revisión legal (Ley 25.326, DPA, posible inscripción ante la AAIP), certificado OV/EV, passkeys (WebAuthn) para owner y approver (C4), copia externa de la auditoría habilitada (C5) y, si se habilita el feed para clientes pagos, confirmación escrita de abuse.ch/Spamhaus. Desde 2026-12-09 también: instalador PowerShell del servidor firmado con el certificado de código (§19.7).

## 19. Despliegue nativo en Windows Server

Requisito del product owner (2026-12-09): "Todo el portal va a correr en Windows, no quiero nada en Linux." Acá se formalizan las decisiones del arquitecto y del CISO. Specs: `control-plane-deployment` (completa); `product-security` "Secretos del plano de control", "Canal autenticado entre el proxy y la API", "Consola con CSP estricta sin runtime de servidor". Slices: 1.34u a 1.34z, 1.34b y 1.34c. Dominios siempre por configuración (`SHIELD_APP_DOMAIN`, `SHIELD_AGENTS_DOMAIN`); en el repo solo `example.com`.

### 19.1 ADR: servicios nativos en vez de contenedores o WSL2

| Opción | Tradeoff | Decisión |
|---|---|---|
| Servicios nativos del SCM, una cuenta virtual por proceso | Sin Linux; `shieldd`, NATS y Caddy ya son Go multiplataforma. Se pierde el aislamiento de compose (raíz de solo lectura, `cap_drop`, redes internas): lo reemplaza el endurecimiento del host (§19.2, §19.4, §19.7). Más trabajo de instalador y de operación | **Elegida** |
| Contenedores Windows | No corren nuestras imágenes Linux (habría que rehacerlas sobre Server Core); con aislamiento de proceso comparten kernel y aportan poco; con aislamiento Hyper-V suman otra capa a operar | Descartada |
| WSL2 o VM Linux en Hyper-V | Es Linux: contradice el requisito | Descartada |
| Node.js como servicio para la consola | Runtime extra, otra cuenta y su parcheo; solo lo justifica el nonce por request | Descartada; plan C de §19.6 |

Consecuencia: el host ES la frontera. Un admin local del servidor equivale a un compromiso de plataforma (threat-model HOST-1 y CP-3).

### 19.2 Topología, puertos y cuentas

```
Internet --80/443--> shield-caddy (único proceso en 0.0.0.0; admin API apagada)
   agents.<dom> mTLS (CA de agentes):  /nats  --> shield-nats ws 127.0.0.1:8443
                                       /v1/*  --+
   app.<dom> TLS:                      /api/v1/* +--> mTLS loopback --> shield-api 127.0.0.1:8080
                                       /*  archivos de C:\Program Files\Shield\web (CSP por página)
 shield-api | shield-ingest | shield-worker --> 127.0.0.1:5432 shield-postgres
 shield-ingest | shield-worker --> 127.0.0.1:4222 shield-nats
 tarea Shield-Backup (SYSTEM): pg_dump | age --> C:\ProgramData\Shield\backup (+ offsite opcional)
```

| Servicio | Proceso | Cuenta | Escucha | Salida | Depende de |
|---|---|---|---|---|---|
| `shield-caddy` | `caddy.exe run --config ...\Caddyfile` | `NT SERVICE\shield-caddy` | 0.0.0.0:80 y :443 | 80 y 443 (ACME) | n/a |
| `shield-api` | `shieldd.exe api --env-file shared.env --env-file api.env` | `NT SERVICE\shield-api` | 127.0.0.1:8080 (TLS, cliente Caddy obligatorio) | bloqueada | `shield-postgres` |
| `shield-ingest` | `shieldd.exe ingest ...` | `NT SERVICE\shield-ingest` | 127.0.0.1:8081 (`/healthz`) | bloqueada | `shield-postgres`, `shield-nats` |
| `shield-worker` | `shieldd.exe worker ...` | `NT SERVICE\shield-worker` | 127.0.0.1:8082 (`/healthz`) | 443, 465, 587 (E2: push, SMTP, feed, LLM, S3) | `shield-postgres`, `shield-nats` |
| `shield-nats` | `nats-server.exe -c ...\nats.conf` | `NT SERVICE\shield-nats` | 127.0.0.1:4222, :8222 (monitoreo), :8443 (WebSocket) | bloqueada | n/a |
| `shield-postgres` | servicio del instalador oficial, renombrado | `NT SERVICE\shield-postgres` | 127.0.0.1:5432 y [::1]:5432 | bloqueada | n/a |
| tarea `Shield-Backup` | `powershell.exe -File Backup-Shield.ps1` | SYSTEM | n/a | solo la copia offsite opcional | n/a |

Todos los servicios: inicio automático; SID de servicio `unrestricted` (lo usan la ACL y el firewall por servicio); `sc.exe privs` reducido a `SeChangeNotifyPrivilege` y `SeCreateGlobalPrivilege`, sin `SeImpersonatePrivilege` (habilita escaladas tipo "potato" a SYSTEM) [NV que PostgreSQL arranque así]; recuperación: reinicio a los 5 s, 30 s y 60 s, contador a cero cada 24 h, también ante salida con error (`failureflag 1`). Las cuentas virtuales no tienen contraseña ni inicio de sesión interactivo.

### 19.3 `shieldd` en Windows

- **Modo servicio**: si `svc.IsWindowsService()`, `svc.Run` con el rol; Stop y Shutdown cancelan el contexto; apagado ordenado en <= 15 s; un error de arranque sale con código distinto de cero para que actúe la recuperación. Fuera del SCM nada cambia.
- **Event Log**: handler de `slog` sobre `x/sys/windows/svc/eventlog`; fuentes `shield-api`, `shield-ingest`, `shield-worker` en Application; IDs 1000 info, 2000 advertencia, 3000 error. `shieldd eventlog install|remove` registra las fuentes (lo corre el instalador como admin; `New-EventLog` no existe en PowerShell 7). Nunca valores secretos (1.9b).
- **Configuración**: `--env-file` repetible (`shared.env` + `<rol>.env` en `C:\ProgramData\Shield\config`), formato `CLAVE=valor` sin interpolación; el archivo gana sobre el entorno; un secreto por nombre dentro del archivo se rechaza en producción igual que en el entorno. Cada rol recibe solo los `*_FILE` que usa (requiere 1.34.8: `api`, `ingest` y `worker` sin la contraseña del dueño).
- **Defaults solo en Windows**: `SHIELD_SECRETS_DIR=%ProgramData%\Shield\secrets`, `SHIELD_NATS_CREDS_DIR=%ProgramData%\Shield\secrets\nats`, `POSTGRES_HOST=127.0.0.1`, `SHIELD_LISTEN_ADDR=127.0.0.1:8080` (hoy `:8080`, todas las interfaces).
- **Chequeo de ACL** (hoy `perms_windows.go` es un no-op): `GetNamedSecurityInfo` + evaluación pura del descriptor (testeable con SDDL en memoria): DACL protegida (`SE_DACL_PROTECTED`), dueño SYSTEM o Administrators, ACEs solo de SYSTEM, Administrators y `NT SERVICE\shield-*` (estas solo lectura). Todo por SID: en un Windows en español el grupo se llama "Administradores". El mapeo exacto archivo a servicio lo controla el chequeo del despliegue contra `deploy/windows/secrets-acl.json`; cada slice que suma un secreto `*_FILE` lo agrega ahí.

### 19.4 Directorios, ACL y secretos en reposo

| Ruta | Acceso, además de SYSTEM y Administrators (control total) | Notas |
|---|---|---|
| `C:\Program Files\Shield\bin\` | lectura y ejecución heredada de Program Files | `shieldd.exe`, `caddy.exe`, `nats-server.exe`, `age.exe`; el chequeo re-verifica hashes |
| `C:\Program Files\Shield\web\` | lectura `shield-caddy` | export estático + `_shield\csp.caddy` |
| `C:\ProgramData\Shield\config\` | lectura: cada servicio sus archivos | sin secretos; herencia deshabilitada |
| `...\Shield\pki\` | lectura `shield-caddy`, `shield-api` | solo público: `issuing.crt`, `root.crt`, `proxy-ca.crt` |
| `...\Shield\secrets\` (carpeta) | ninguno | herencia deshabilitada; los servicios abren por ruta (`SeChangeNotifyPrivilege`); SACL de auditoría |
| `secrets\master_key`, `issuing.key.enc`, `api-proxy.key` | lectura `shield-api` | |
| `secrets\db_app_password` | lectura `shield-api`, `shield-ingest`, `shield-worker` | |
| `secrets\caddy-proxy-client.key` | lectura `shield-caddy` | |
| `secrets\nats\<tenant>.creds` | lectura `shield-ingest`, `shield-worker` | |
| `secrets\postgres_password`, `postgres_superuser_password`, `backup.pgpass` | ninguno | CLI de administración y tarea de backup |
| `...\Shield\data\{postgres,nats,caddy}\` | modificar: el servicio dueño | claves TLS y cuenta ACME en `caddy`; `-DataRoot` permite otro volumen; BitLocker recomendado |
| `...\Shield\backup\` | ninguno | solo `.age` |
| `...\Shield\logs\` | modificar: `shield-nats`, `shield-caddy` | `shieldd` usa el Event Log |

DPAPI (ADR 21):

| Opción | Tradeoff | Decisión |
|---|---|---|
| ACL por SID + BitLocker | La ACL frena a toda cuenta no admin; BitLocker cubre el disco robado; el backup se restaura en otro hardware | **Elegida** |
| DPAPI de máquina por archivo | Lo descifra cualquier proceso local que pueda leer el archivo, justo lo que ya frena la ACL; un admin lo abre igual; ata los secretos al hardware (el backup los tendría que guardar sin envolver); `shieldd secrets rotate-master` (1.13b) y `SHIELD_MASTER_KEY_PREVIOUS_FILE` pasarían a tener dos formatos | Descartada |
| DPAPI de usuario de cada cuenta virtual | Ata el secreto al servicio, pero un mismo secreto necesita un blob por servicio y la rotación la tiene que hacer cada cuenta | Descartada en el MVP; revisar con una clave en TPM |

### 19.5 Caddy en Windows y canal con la API (ADR 20)

- `deploy/windows/caddy/Caddyfile`: `http_port 80` y `https_port 443` (Windows no tiene puertos privilegiados: sin el mapeo 8080/8443 de compose), `admin off` (la API de admin en `localhost:2019` dejaría a cualquier proceso local reconfigurar el proxy; recargar = reiniciar el servicio), `storage file_system C:/ProgramData/Shield/data/caddy` (no depende del perfil de la cuenta virtual), log a archivo con rotación, mismos sitios y encabezados que la versión de compose.
- **mTLS en loopback**: `shieldd pki proxy init` crea una CA local efímera (su clave se descarta después de emitir), un cert de servidor `shield-api.internal` para la API y uno de cliente para Caddy, de 2 años (el chequeo avisa 60 días antes; rotar = volver a correrlo). Caddy usa `reverse_proxy https://127.0.0.1:8080` con `transport http { tls_client_auth ...; tls_trust_pool file ...; tls_server_name shield-api.internal }` [NV sintaxis en la versión fijada]. La API exige `RequireAndVerifyClientCert`; sin `SHIELD_API_TLS_CERT_FILE`, `SHIELD_API_TLS_KEY_FILE` y `SHIELD_PROXY_CLIENT_CA_FILE`, en producción en Windows no arranca.
- **Contrato `X-Client-Cert-Sha256`** (cierra 1.34.11): hex en minúsculas del SHA-256 del DER del cert hoja del agente, de `{http.request.tls.client.fingerprint}`; Caddy lo pisa en `agents.<dom>` y lo borra en `app.<dom>`; la API lo cree solo por el canal mTLS. Lo mismo con `X-Forwarded-For`: en Windows manda el par autenticado, no `SHIELD_TRUSTED_PROXIES`. La alternativa Linux puede adoptar el mismo canal; mientras tanto sigue con la subred fija.
- NATS no cambia: el WebSocket queda en loopback y la autenticación es el JWT/nkey de cada agente.

### 19.6 Consola estática y CSP en build (ADR 19)

Hoy `web/src/proxy.ts` pone una CSP con nonce por request y `layout.tsx` fuerza `dynamic = 'force-dynamic'`. Un export estático no puede emitir nonces. Diseño:

1. `next.config.ts`: `output: 'export'` (reemplaza `'standalone'` de 1.34.10) y `trailingSlash: true`; `rewrites` solo en `next dev`. Se borran `proxy.ts` y `force-dynamic`. Los encabezados fijos (`Referrer-Policy`, `Permissions-Policy`, HSTS) pasan al snippet de Caddy con los valores más estrictos de hoy.
2. `web/scripts/csp-from-export.mjs` corre después de `next build` y, por cada HTML de `out/`:
   - calcula SHA-256 de cada `<script>` inline (los `self.__next_f.push(...)`) y de cada `<style>` inline;
   - reemplaza los `<script src="/_next/static/...">` por UN script inline cargador, con hash, que crea esos scripts con `async` (los tags de Next ya son `async`, así que el orden no cambia de garantías) y `noModule` donde corresponda; con `strict-dynamic` heredan la confianza, igual que los chunks que Next carga después. Borra los `<link rel=preload as=script>`, que serían violaciones. Es el patrón de CSP estricta por hashes para páginas estáticas;
   - FALLA si encuentra manejadores `on*=`, URLs `javascript:`, scripts de otro origen, `<base>` o un script con `src` y contenido;
   - escribe `out/_shield/csp.caddy`: un matcher por página (`/login/`, `/login/index.html`) con su `Content-Security-Policy`, y `default-src 'none'; frame-ancestors 'none'` para lo demás. Lo importan el Caddyfile de Windows y el de compose.
3. Política de cada página: `default-src 'self'; script-src 'strict-dynamic' 'sha256-...'; style-src 'self' 'sha256-...'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests`. Sin `unsafe-inline` ni `unsafe-eval`.
4. Restricciones para la web: sin segmentos dinámicos con ID (`/hosts/[id]`); el detalle va por query string (`/hosts/detalle/?id=`) con `useSearchParams` dentro de `Suspense`; sin `next/image` optimizado, Server Actions ni cookies leídas del lado del servidor (la sesión ya la maneja la API Go). Afecta 1.38, 1.39 y 2.16.
5. Verificación: Vitest del script con HTML de muestra; E2E (1.40) en Chromium, Firefox y WebKit con cero `securitypolicyviolation`.
6. Planes B y C: si el cargador rompe la hidratación en algún motor, `script-src 'self' 'sha256-...'` sin `strict-dynamic` (sigue sin `unsafe-*`; riesgo residual aceptable porque el origen no sirve scripts controlados por usuarios y la API responde JSON con `nosniff`). Solo si eso también falla, Node.js como servicio (con WinSW) y nonce por request.

Conclusión: el export estático mantiene una CSP estricta; el servidor no necesita Node.js.

### 19.7 Instalador, chequeo, upgrade y desinstalación

- `deploy/windows/Install-Shield.ps1` (Windows PowerShell 5.1, compatible con 7) + `Shield.Install.psm1`, con `SupportsShouldProcess` y `-ValidateOnly`. Parámetros: `-AppDomain`, `-AgentsDomain`, `-AcmeEmail`, `-PublicIPs`, `-RootExportPath`, `-AdminCidrs`, `-DataRoot`, `-BackupRecipient`, `-BinaryCache`.
- Pasos idempotentes: validar (Server 2022 o 2025, admin, 80 y 443 libres, espacio, parámetros) → tomar binarios (descarga o `-BinaryCache`) y verificar SHA-256 contra `versions.json` → carpetas y ACL por SID (`icacls` con `*S-1-5-32-544`) → PostgreSQL con el instalador oficial desatendido y `--optionfile` (la contraseña no queda en la línea de comandos), cuenta virtual, `listen_addresses` y `pg_hba` solo loopback con `scram-sha-256`, locale independiente del SO → secretos generados → servicios → `shieldd eventlog install` → firewall y auditoría (1.34b) → `shieldd migrate` → `pki init --root-export` → `pki proxy init` → primer tenant y owner → tarea de backup (1.34c) → chequeo.
- **Chequeo del despliegue**: `Test-ShieldDeployment.ps1` (host: servicios, cuentas, privilegios, puertos solo en loopback, firewall, Defender sin exclusiones, BitLocker, auditoría, hashes de binarios) que llama a `shieldd doctor` (app: config, ACL contra `secrets-acl.json`, base, bus, CA raíz ausente, vencimientos, último backup). Sale con código distinto de cero si algo no está sano.
- **Upgrade**: verificar hashes → backup → parar servicios → binarios actuales a `bin\previous\` → nuevos → `migrate` → arrancar → chequeo; si falla, vuelve a los binarios previos y la guía indica el restore del backup previo.
- **Desinstalación**: quita servicios, reglas, tarea y fuentes del Event Log; conserva `data`, `secrets` y `backup` salvo `-RemoveData` con confirmación; nunca borra backups.
- **Firma**: el script se firma con el certificado de código (gate antes de vender). Hasta entonces el release publica su SHA-256 y la guía pide verificarlo antes de `Unblock-File`.
- **Localización**: grupos por SID, reglas de firewall por `Name` (no `DisplayName`), subcategorías de `auditpol` por GUID.
- **Endurecimiento (1.34b)**: entrada solo TCP 80 y 443 hacia `shield-caddy`; bloqueo explícito de 5432, 4222, 8222, 8443 y 8080 a 8082; salida bloqueada salvo loopback para api, ingest, nats y postgres; RDP y WinRM restringidos a `-AdminCidrs` (si falta, advertencia; nunca se habilitan); Defender activo y sin exclusiones (regla de producto; costo: algo de rendimiento de PostgreSQL, aceptable para < 100 hosts); auditoría de alta de servicios, cambios de firewall y de la política, y acceso y cambio de permisos en `secrets`; BitLocker recomendado con la clave de recuperación fuera del servidor; Windows Update en ventana de mantenimiento documentada, el chequeo avisa si el último parche tiene más de 35 días.

### 19.8 Backups (1.34c)

- Tarea `Shield-Backup` diaria (02:30, SYSTEM, `StartWhenAvailable`), con el script en `Program Files` (solo admins escriben).
- Rol `shield_backup` con `LOGIN BYPASSRLS` y `pg_read_all_data`: con `FORCE ROW LEVEL SECURITY`, `pg_dump` como dueño falla porque desactiva `row_security`. Contraseña en `secrets\backup.pgpass`.
- Tubería binaria `pg_dump -Fc | age -R recipients.txt` armada con `System.Diagnostics.Process` y copia de streams: el pipe de Windows PowerShell 5.1 entre ejecutables no es binario, y en un pipe de `cmd.exe` solo se ve el código de salida del último. Si cualquiera falla, se borra el `.age` parcial. El dump no toca el disco sin cifrar.
- Secretos: `tar.exe` (incluido en Windows) de `secrets`, `config` y `pki` por la misma tubería hacia `age`.
- Retención 14 días; copia offsite opcional (`-OffsitePath`); resultado al Event Log (fuente `shield-backup`) y a `backup\last-success.json` (el chequeo da no sano pasadas 26 h).
- `age` para Windows fijado por versión y SHA-256. La clave privada nunca vive en el servidor: para un restore se trae en un medio externo y se retira después.

### 19.9 CI

- `server-windows` (cada PR): `go test ./...` de `server` en `windows-latest`. La integración con Docker sigue en ubuntu (mismo PostgreSQL 17 y NATS).
- `windows-deploy.yml` (PRs que tocan `deploy/windows`): PSScriptAnalyzer, Pester 5 (nupkg fijado por SHA-256, no `Install-Module` sin verificar) y `-ValidateOnly`.
- Humo completo (manual y nocturno, lento): instalación con certificados locales de Caddy, chequeo sano, kill de `shield-api` y reinicio, HTTP a HTTPS, 5432 y 4222 inalcanzables por la IP no loopback, backup y restore con una clave `age` generada en el job, desinstalación. Resuelve los [NV] de §19.10. Compila el CI; nadie compila local.

### 19.10 Verificados / sin verificar

| Ítem | Estado | Fuente |
|---|---|---|
| `svc.Run`, `svc.IsWindowsService`; `mgr.Config` con `ServiceStartName`, `SidType`, `DelayedAutoStart`; `SetRecoveryActions`, `SetRecoveryActionsOnNonCrashFailures`; `eventlog.InstallAsEventCreate`; `SecurityDescriptorFromString`, `GetNamedSecurityInfo`, `SE_DACL_PROTECTED`, `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO` | [V] | código de `golang.org/x/sys` v0.50.0 (la versión de `server/go.mod`) en el module cache |
| `perms_windows.go` no-op; `proxy.ts` con nonce; `force-dynamic`; `output: 'standalone'`; `SHIELD_LISTEN_ADDR` por defecto `:8080`; `Load` exige `POSTGRES_PASSWORD` en todo subcomando | [V] | repo, 2026-12-09 |
| NATS como servicio | [NV] conocimiento previo, no re-consultado hoy (esta sesión no tuvo acceso web): `nats-server.exe` trae soporte nativo del SCM (`svc.Run`), se registra con `sc.exe create ... binPath= "nats-server.exe -c ..."` y `NATS_STARTUP_DELAY` ajusta la espera de arranque. Sin WinSW | docs.nats.io, "Windows Service"; lo confirma el humo de §19.9 |
| Caddy como servicio | [NV] mismo caso: Caddy 2 corre bajo el SCM de forma nativa (`sc.exe create ... binPath= "caddy.exe run ..."`); `sc.exe` no recarga (con `admin off`, recargar = reiniciar). WinSW (MIT) solo si el humo falla | caddyserver.com/docs/running, "Windows service" |
| PostgreSQL | [NV] instalador EDB desatendido (`--mode unattended`, `--optionfile`, `--servicename`, `--serviceaccount`); que deje `listen_addresses='*'` por defecto; arranque con cuenta virtual y sin `SeImpersonatePrivilege`. Plan B: binarios zip + `initdb` + `pg_ctl register` | postgresql.org/download/windows |
| CSP del export | [NV] que Next 16 rechace `proxy.ts`, `rewrites` y segmentos dinámicos sin `generateStaticParams` con `output: 'export'`; que el cargador inline con hash + `strict-dynamic` hidrate igual en los tres motores. No se usa la coincidencia de hash con scripts externos vía SRI: soporte desparejo entre navegadores | nextjs.org (Static Exports, CSP), web.dev "Strict CSP"; lo confirma el E2E de 1.40 |
| Firewall por servicio | [NV] reglas `-Service` con el SID de una cuenta virtual; si el firewall filtra loopback | learn.microsoft.com, módulo NetSecurity |
| `age` | [NV] versión vigente, binario `windows-amd64`, licencia BSD-3-Clause | github.com/FiloSottile/age |
| `windows-latest` | [NV] hoy Windows Server 2025, con admin; Pester preinstalado (igual se fija el nuestro) | imágenes de runners de GitHub |
