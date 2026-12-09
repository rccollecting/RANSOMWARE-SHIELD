# Tasks: MVP detectar y aislar (`mvp-detect-and-isolate`)

Nota de forma: el skill pide < 530 palabras, pero este cambio tiene 94 slices. Cada tarea va en 1 línea y los detalles viven en `design.md` (se cita la sección). Numeración: `PR E.N` es el slice, `E.N.k` la tarea. Las letras (`1.4b`, `2.6c`) son slices agregados al integrar `product-security` y las decisiones del CISO del 2026-12-08 (C1 a C5), para no renumerar los existentes. `depende de: 1.1` significa 1.1a y 1.1b. Los archivos de migración se citan por nombre (`*_audit_log.sql`) porque goose les asigna el número al mergear.

Re-plan del 2026-12-09 (requisito del product owner: "Todo el portal va a correr en Windows, no quiero nada en Linux"): el despliegue de referencia es nativo en Windows Server 2022/2025 (design §19). Entran 1.34u a 1.34z y 1.34c, se rehace 1.34b con equivalentes de Windows, 1.34 queda como alternativa Linux y se ajustan 1.15b, 1.35, 1.35b y 1.40. Las letras siguen el orden de dependencias, salvo 1.34b y 1.34c, que van después del instalador.

## Review Workload Forecast

| Field | Value |
|-------|-------|
| Estimated changed lines | 33.100 a 35.100 (E1: 21.100 a 22.100, E2: 12.000 a 13.000) |
| 400-line budget risk | High |
| Chained PRs recommended | Yes |
| Suggested split | 101 PRs de <= 400 líneas: 63 en Entrega 1 y 38 en Entrega 2 (30 slices por seguridad del producto y decisiones del CISO; 7 por el despliegue nativo en Windows: 1.34u a 1.34z y 1.34c) |
| Delivery strategy | auto-chain |
| Chain strategy | stacked-to-main |

Decision needed before apply: No
Chained PRs recommended: Yes
Chain strategy: stacked-to-main
400-line budget risk: High

Principio del CISO (2026-12-08): "cada control viaja con la capacidad que protege". Entrega 1 es SOLO modo sombra: el agente observa y nunca aísla, mata ni contiene, así que las amenazas de "plataforma convertida en arma" (threat-model Top 1 y 2) se activan recién en E2. Por eso E1 queda liviana, con la línea base: CI seguro (1.1a, 1.1b), secretos por `*_FILE` y rechazo de secretos por entorno en producción (1.9b, 1.13b), TOTP para todos los roles y bloqueo (1.12b), `audit_log` (1.11b), sobre firmado con `sigs[]` y anti-replay (1.5), límites numéricos de `policyguard` aplicados por el agente (1.4b, 1.5b), lista de redes de Caddy (1.34b), `ransim` aislado (1.36, 1.36b), `SECURITY.md` y el runbook de plataforma como documento (1.35b). **En E1 los cambios de allowlist, `protegido` y demás políticas los hace UNA persona con TOTP y quedan auditados (1.20b)**, porque en sombra solo cambian lo que "habría" pasado. En E2 entran, junto con la capacidad de respuesta que protegen: cuatro ojos (servidor y web), clasificador de reducciones, guardrail de `mgmt_ips`, C1 (evidencia local), aviso por email, C3, C5, rotación de claves y simulacro.

Decisión del CISO (2026-12-08): `auto-chain` con `stacked-to-main`. `sdd-apply` implementa un slice autónomo por vez, con commits por unidad de trabajo, y cada PR se revierte solo. Más de 2 PRs encadenados requieren PR tracker en borrador (chained-pr).

Supuestos de este desglose: (a) el código generado de `contracts/gen/` se marca `linguist-generated` y no cuenta para las 400 líneas; (b) vista web en vivo por polling cada 5 s (el design no fija mecanismo, cumple <= 10 s); (c) los límites numéricos de `policyguard` son valores INICIALES (decisión del CISO) y se calibran con los datos de sombra antes de E2 (2.24.6); (d) cada control de seguridad entra con la capacidad que protege: CI de seguridad antes que todo (1.1b), límites de `policyguard` antes de la política firmada (1.4b, 1.5b), auditoría y TOTP antes de cualquier cambio de política (1.11b, 1.12b, 1.20b); cuatro ojos y clasificador, en E2 antes de habilitar `auto_response_enabled` en cualquier tenant (2.6d a 2.6g, exigido por 2.8.4).

### Suggested Work Units

| Unit | Goal | PRs | Notes |
|------|------|-----|-------|
| U1 | Repo listo, CI seguro y contratos | 1.1a, 1.1b, 1.2 | Base de todo. 1.1b (CI de seguridad) se mergea antes que cualquier otro slice |
| U2 | Dominio, límites y pipeline del agente (Linux) | 1.3 a 1.8b (incluye 1.4b, 1.5b, 1.8b) | Pista A, sin Windows. `policyguard` es módulo propio (en E1 solo `Validate`) |
| U3 | Servidor: datos, secretos, auditoría, auth, PKI, NATS, enrolamiento, ingest, incidentes, API, cambios de política con una persona | 1.9 a 1.20b (incluye 1.9b, 1.11b, 1.12b, 1.13b, 1.18b) | Pista B |
| U4 | Sensores Windows | 1.21 a 1.28 (incluye 1.23b) | Pista D, necesita puertos de 1.6 |
| U5 | Agente instalable, canal, servicio y release | 1.29 a 1.33b | Une pistas A, B y D |
| U6 | Deploy en Windows Server (referencia), alternativa Linux, docs, laboratorio y runbook de plataforma | 1.34 a 1.36b (incluye 1.34u a 1.34z, 1.34b, 1.34c, 1.35b, 1.36b) | Pista F. 1.34 (compose) es la alternativa Linux; la referencia es 1.34u a 1.34c (design §19) |
| U7 | Web mínima | 1.37 a 1.40 (incluye 1.39b: alertas de guardrail y usuarios) | Pista E |
| U8 | Respuesta en el agente, cuatro ojos y auditoría | 2.1 a 2.9c (incluye 2.1b, 2.5b, 2.6b a 2.6g, 2.9b, 2.9c) | WFP, kill, comandos, C1, break-glass, kill switch, cuatro ojos, copia externa de auditoría (C5), rotación de claves y simulacro |
| U9 | Aprobación humana y aviso fuera de banda | 2.10 a 2.17c (incluye 2.13b, 2.13c, 2.17b, 2.17c) | Servidor, push, mobile, SMTP, C3, web de cambios pendientes |
| U10 | Reporte, feed, cierre | 2.18 a 2.24 | Plantilla, narrativa, feed, lab E2, calibración de límites |

### Grupos paralelizables (sin dependencia entre sí, una vez cumplidas las deps)

| Grupo | Slices | Condición |
|-------|--------|-----------|
| G1 | 1.2, 1.3 y 1.4b | tras 1.1b |
| G2 | pista A (1.4, 1.5, 1.5b, 1.6 a 1.8b) y pista B (1.9 a 1.13b) | tras 1.1b; B no toca el agente |
| G3 | 1.21 a 1.28 y 1.23b (sensores) entre sí, y 1.34 (deploy) | sensores tras 1.6; 1.23b tras 1.23; deploy tras 1.9b y 1.15 |
| G4 | web 1.37 con servidor 1.16 a 1.20b | 1.37 solo necesita 1.2 y 1.12b |
| G5 | 1.9b y 1.11b (secretos y auditoría) con `policyguard` (1.4b) | independientes hasta 1.12b y 1.20b |
| G6 | 2.1 a 2.4 (agente) con 2.6, 2.6b, 2.6d a 2.6g (cuatro ojos) y 2.10 (servidor) | tras 1.31 y 1.18 respectivamente; los cuatro ojos deben estar antes de 2.8.4 |
| G7 | 2.14 (mobile) con 2.13b (SMTP), 2.18 (reporte) y 2.20 (feed servidor) | tras sus deps |
| G8 | 1.34v y 1.34w (Windows) entre sí; después 1.34x y 1.34y en paralelo; 1.34b y 1.34c en paralelo | 1.34v y 1.34w tras 1.34u; 1.34x tras 1.34v, 1.34w y 1.15b; 1.34y tras 1.34v y 1.37; 1.34b y 1.34c tras 1.34z |

Comandos de test (design §14): `cd agent && go test ./internal/domain/... ./internal/app/...` (unit, cualquier SO); `cd agent && go test ./...` (Windows); `cd agent && go test -tags=integration ./internal/adapters/windows/...` (Windows, admin); `cd contracts/policyguard && go test ./...` (y `-fuzz=FuzzValidate -fuzztime=30s`); `cd server && go test ./...`; `cd server && go test -tags=integration ./...` (Docker); `pnpm --filter web test`; `pnpm --filter mobile test`; `golangci-lint run ./...`; `pnpm -r lint`; `pnpm -r typecheck`. Seguridad (design §18.7), en cada módulo Go: `govulncheck ./...` y `gosec ./...`; `gitleaks detect`; `pnpm audit --audit-level high`; `scripts/check-pinned-actions.sh`. Despliegue en Windows (design §19.9, solo en CI `windows-latest`): `cd server && go test ./...`; `Invoke-Pester deploy/windows/tests`; `Invoke-ScriptAnalyzer -Path deploy/windows -Recurse`; `deploy/windows/Install-Shield.ps1 -ValidateOnly`.

---

# PARTE 1: ENTREGA 1 (modo sombra, se pilotea sola)

Criterio de cierre E1 (proposal): Critical en sombra <= 2 s p95, <= 1 Critical falso por 100 hosts/semana, CPU < 2 % y RAM < 150 MB, evento en web <= 10 s, servidor en < 30 min, el agente rechaza el 100 % de los sobres bien firmados que violan los límites numéricos, de canarios y de allowlist, y el CI de seguridad corre desde el primer PR. Nada de E1 ejecuta acciones de respuesta.

## 1. Bootstrap y contratos

### PR 1.1a Bootstrap del monorepo y CI base (~330 líneas, depende de: nada)
Meta: repo listo en GitHub: módulos, workspaces, lint, tests y CI verde con un test humo por módulo, con permisos mínimos y acciones fijadas por SHA desde el primer commit.
Specs: habilita todas; `control-plane-deployment` "Secretos fuera del repositorio"; `product-security` "Desarrollo seguro en CI" (permisos y fijación por SHA).
- [x] 1.1a.1 Crear `go.work`, `agent/go.mod`, `server/go.mod`, `contracts/gen/go/go.mod` con un `doc.go` y un test humo en cada uno
- [x] 1.1a.2 Crear `pnpm-workspace.yaml`, `package.json` raíz con scripts `lint` y `typecheck`, `web/` y `mobile/` vacíos con `package.json` mínimo
- [x] 1.1a.3 Crear `.golangci.yml` y `tools/` con `go.mod` para `ransim` (solo `main.go` vacío bajo `//go:build ransimlab`)
- [x] 1.1a.4 Crear `.github/workflows/ci.yml` con `permissions: contents: read` a nivel workflow: job ubuntu (golangci-lint, `go test` de server y dominio del agente, `pnpm -r lint` y `typecheck`) y job windows (solo `go build` y `go test ./...` del agente con `GOOS=windows`). Todo `uses:` apunta a un SHA completo con el tag en comentario
- [x] 1.1a.5 Modificar `.gitignore`: agregar `*.nk`, `*.creds`, `*.p8`, `*service-account*.json` y `deploy/secrets/*` (salvo su README)
- [x] 1.1a.6 Marcar `contracts/gen/**` como `linguist-generated` en `.gitattributes`
- [x] 1.1a.7 Modificar `README.md` con la estructura del monorepo y los comandos de test del design §14
Tests: los tests humo corren verdes en CI en ubuntu y windows. Un PR de prueba con un error de lint hace fallar el job.

### PR 1.1b CI de seguridad y desarrollo seguro (~270 líneas, depende de: 1.1a)
Meta: desde el primer PR de código, el CI falla ante vulnerabilidades alcanzables, hallazgos altos, secretos, dependencias npm altas, acciones sin fijar. Se mergea antes que cualquier otro slice.
Specs: `product-security` "Desarrollo seguro en CI" ("Secreto en un PR", "Vulnerabilidad alcanzable", "Acción sin fijar"); design §18.7; threat-model SC-1 a SC-4.
- [x] 1.1b.1 Test primero: `scripts/check-pinned-actions.sh` falla con `scripts/testdata/workflows/unpinned.yml` (acción por tag) y pasa con `pinned.yml` (SHA de 40 hex)
- [x] 1.1b.2 Crear `scripts/check-pinned-actions.sh` y el job `pin-check` en `ci.yml`
- [x] 1.1b.3 Job `security-go` en matriz por módulo (`agent` con `GOOS=windows`, `server`, `contracts/gen/go`, `tools/ransim` con `-tags ransimlab`): `govulncheck ./...` (falla si hay vulnerabilidad alcanzable) y `gosec ./...` (falla si hay hallazgo alto sin `#nosec Gxxx -- motivo`)
- [x] 1.1b.4 Job `secrets-scan`: `gitleaks` CLI (binario con checksum verificado) sobre el diff del PR, con `.gitleaks.toml`; workflow `security-weekly.yml` (cron) con historial completo y `pnpm audit`
- [x] 1.1b.5 Job `security-js`: `pnpm audit --audit-level high`
- [x] 1.1b.6 Crear `.github/dependabot.yml` (`gomod` por módulo, `npm`, `github-actions`, `docker`; semanal)
- [x] 1.1b.7 Documentar en `README.md` las convenciones: `#nosec` justificado, cómo actualizar un SHA de acción, mergear solo con CI verde y revisión humana (sin branch protection en el plan gratuito, SC-7)
- [x] 1.1b.8 Autotest de CI (`workflow_dispatch`): `scripts/testdata/vulnmod/` (módulo fuera de `go.work`, con una dependencia de CVE conocido que el código llama (módulo elegido: golang.org/x/text v0.3.6, GO-2021-0113, verificado en vuln.go.dev y proxy.golang.org)) hace fallar `govulncheck`; un archivo temporal con una clave privada falsa generada en el momento hace fallar `gitleaks detect --no-git` (nunca se commitea)
Tests: `pin-check` rojo y verde con fixtures; el autotest confirma que los escaneos detectan lo esperado.

### PR 1.2 Contratos OpenAPI y generación (~380 líneas escritas + generado, depende de: 1.1)
Meta: fuente única de tipos de REST y de eventos NATS, con chequeo de drift en CI.
Specs: `endpoint-detection` (forma de Signal), `agent-enrollment` (heartbeat, política), `tenant-management` "Atribución por credencial".
- [x] 1.2.1 Escribir `contracts/openapi/shield.v1.yaml` (OpenAPI 3.0.3) con schemas `Signal`, `Decision`, `Heartbeat`, `SignedEnvelope` (`payload` + `sigs[]` con `kid` y `sig`, forward compatible con C2), `Policy`, `AgentEvent`
- [x] 1.2.2 Agregar rutas E1: enroll, login, hosts, incidents, allowlist, protected, policies, enrollment-tokens (solo firma y errores)
- [x] 1.2.3 Configurar `oapi-codegen` a `contracts/gen/go` y `openapi-typescript` a `contracts/gen/ts`, con script `scripts/gen.sh` (o `pnpm gen`)
- [x] 1.2.4 Agregar job de CI que regenera y falla si hay diff
- [x] 1.2.5 Test: validar el YAML con un linter OpenAPI y compilar `contracts/gen/go`
Nota: size:exception aprobada por el CISO (contrato declarativo, ~460 líneas de YAML).
Tests: CI de drift rojo si se edita el YAML sin regenerar.

## 2. Pista A: dominio y pipeline del agente (Linux)

### PR 1.3 Score puro (~350 líneas, depende de: 1.1)
Meta: `Engine.Observe` con noisy-OR, decaimiento, topes por tipo, disparo directo e histéresis.
Specs: `risk-scoring` Score local, Umbrales, Canario es Critical; escenarios "Señales independientes", "Decaimiento", "Cruce de umbral", "Canario tocado".
- [x] 1.3.1 Test primero: tabla con los ejemplos del design §4.3 (shadow delete + masiva = 85, + ráfaga = 95; hash solo = 77)
- [x] 1.3.2 Crear `agent/internal/domain/signal.go` y `weights.go` (tabla de pesos y topes por defecto)
- [x] 1.3.3 Crear `agent/internal/domain/score.go`: ventana W=300 s, decaimiento H=60 s, `P_k` con tope, score del host
- [x] 1.3.4 Agregar disparo directo `canary_modified` = 100 y niveles High >= 70 / Critical >= 90 con histéresis (-10 durante 120 s)
- [x] 1.3.5 Crear test de arquitectura `agent/internal/domain/arch_test.go` sobre `go list -deps` (domain solo stdlib; agent y server no se importan)
Tests: table-driven tal cual, decaimiento por tiempo inyectado, un sensor solo no llega a Critical.

### PR 1.4 Allowlist y `Decide` (~330 líneas, depende de: 1.3)
Meta: función pura de decisión por nivel, perfil protegido, modo sombra y kill switch.
Specs: `risk-scoring` Allowlist, Modo sombra por defecto ("Backup legítimo", "Critical en sombra"); `incident-management` "Etiqueta sin servidor"; `endpoint-detection` "Proceso allowlisted toca un canario".
- [x] 1.4.1 Test primero: matriz nivel x protegido x modo x kill switch (design §4.4), incluida la salida "habría hecho: ..."
- [x] 1.4.2 Crear `agent/internal/domain/allowlist.go`: SHA-256 o firmante + ruta, ruta sola rechazada, proceso permitido da p=0
- [x] 1.4.3 Crear `agent/internal/domain/decide.go` con `Decide(a, p, h, ks) []Action` y exclusión de procesos críticos y sin atribución
- [x] 1.4.4 Defaults: `mode=shadow`, `auto_enabled=false`
Tests: ningún camino en sombra devuelve acciones ejecutables; protegido nunca devuelve `isolate_full` automático.

### PR 1.4b `contracts/policyguard`: límites y `Validate` (~340 líneas, depende de: 1.1b)
Meta: paquete compartido de solo stdlib con los límites embebidos y la validación pura de una política.
Specs: `product-security` "Guardrails del agente" (escenarios de rechazo: `%TEMP%`, canarios apagados, umbral para aislar todo, una sola señal alcanza Critical); design §18.2, ADR 15. La regla de `mgmt_ips` y `server_ips` entra en E2 (2.1b).
- [x] 1.4b.1 Test primero (table-driven, una fila por regla de §18.2): canarios apagados o sin ubicaciones; allowlist con ruta en `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `Downloads` o perfil, ítem sin SHA-256 ni firmante, firmante o hash comodín o vacío; High fuera de 60 a 85; Critical fuera de 85 a 98 (Critical 40 rechaza); Critical menos High < 10; tope por tipo x 100 >= Critical (0.95 con Critical 90 rechaza, el canario queda exento); `H` fuera de 15 a 300 s; `W` fuera de 60 a 900 s
- [x] 1.4b.2 Crear `contracts/policyguard/go.mod` (módulo propio, solo stdlib) y `limits.go` con los límites como constantes (comentario: valores INICIALES, se calibran en sombra)
- [x] 1.4b.3 Crear `policy.go` (tipos mínimos con los campos que mira el guard) y `validate.go`: `Validate(Policy) []Violation` pura, sin I/O, con `Violation{Rule, Detail}`
- [x] 1.4b.4 `FuzzValidate`: nunca entra en pánico y toda política que pasa cumple los invariantes
- [x] 1.4b.5 Test de arquitectura: el módulo solo importa stdlib
- [x] 1.4b.6 Agregar el módulo a `go.work` y a la matriz `security-go` de 1.1b
Tests: `cd contracts/policyguard && go test ./...`; corre en ubuntu.

### PR 1.5 Sobre firmado con lista de firmas, anti-replay y política v1 (~350 líneas, depende de: 1.3)
Meta: sobre `{payload, sigs[]}` Ed25519, verificación y política v1 con defaults embebidos. Los guardrails entran en 1.5b.
Specs: `risk-scoring` Política versionada ("Servidor inalcanzable", "Política vieja", "Política corrupta"); `host-isolation` órdenes inválidas; `product-security` "Sobre firmado con lista de firmas" (decisión C2).
- [x] 1.5.1 Test primero: firma inválida, `seq` menor o igual, vencido, otro tenant, tolerancia de reloj ±5 min; sobre con firma del tenant más otra de `kid` desconocido se acepta; `sigs` vacío y todas inválidas se rechazan
- [x] 1.5.2 Crear `agent/internal/domain/envelope.go` (verificación sobre bytes exactos; acepta con al menos una firma válida de la clave del tenant fijada, ignora `kid` desconocido) y `policy.go` (campos de design §4.6)
- [x] 1.5.3 Embeber defaults en `agent/internal/domain/policy_default.go`
- [x] 1.5.4 Test de re-verificación de política cacheada que no valida: arranca en sombra con defaults
- [x] 1.5.5 Rechazar `kind` de sobre desconocido (design §4.6)
Tests: tabla de sobres inválidos, ninguno se aplica.

### PR 1.5b Límites al recibir y cargar una política (~320 líneas, depende de: 1.5, 1.4b)
Meta: `ApplyPolicy` pura = firma + `Validate`. Rechazo completo si viola un límite. Una firma válida NO alcanza. El clasificador de reducciones (`Classify`) entra en E2 (2.6d).
Specs: `product-security` "Guardrails del agente" (escenarios de rechazo y "Replay de una política vieja"); criterio de éxito "el agente rechaza el 100 % de los sobres bien firmados que violan los límites".
- [x] 1.5b.1 Test primero: corpus de >= 12 sobres con FIRMA VÁLIDA (clave efímera generada en el test) que violan cada regla de `Validate`; el agente rechaza el 100 % y no aplica ninguno
- [x] 1.5b.2 Crear `agent/internal/domain/applypolicy.go`: `ApplyPolicy(envelope, current, lastSeq) Result` (aceptada, o rechazada con `Violations`)
- [x] 1.5b.3 Test: v10 (más permisiva) tras v12 se rechaza por `seq`; política cacheada que no pasa guardrails al cargar arranca con defaults en sombra (mismo camino que firma inválida)
- [x] 1.5b.4 Actualizar `arch_test.go` de 1.3: el dominio importa solo stdlib y `contracts/policyguard`
- [x] 1.5b.5 Test: ningún campo de política puede cambiar los límites (viven en el binario)
Tests: `go test ./internal/domain/...` en ubuntu.

### PR 1.6 Pipeline, puertos y dobles (~390 líneas, depende de: 1.4, 1.5b)
Meta: sensores a enriquecedor a score a decisor a outbox, 100 % con fakes.
Specs: `endpoint-detection` "Detección sin nube ni LLM" ("Sin red"); `risk-scoring` "Critical en sombra".
- [x] 1.6.1 Crear `agent/internal/ports/ports.go` con `SignalSource`, `Isolator`, `ProcessKiller`, `PolicyStore`, `EventSink`, `Clock` (design §12)
- [x] 1.6.2 Crear `agent/internal/adapters/fake/` (señales en memoria, sink, clock, isolator que registra)
- [x] 1.6.3 Crear `agent/internal/app/pipeline.go` (1 goroutine de score, enricher con timeout de 300 ms como puerto)
- [x] 1.6.4 Test: señal de canario en fake produce `Decision` Critical "habría aislado" y 0 llamadas al Isolator
- [x] 1.6.5 Test: sin sink disponible, los eventos quedan en el outbox fake
- [x] 1.6.6 `PolicyStore.Apply` del fake delega en `domain.ApplyPolicy` (1.5b)
Tests: `go test ./internal/app/...`.

### PR 1.6b Alinear contrato de política y recarga en caliente (~380 líneas, depende de: 1.6)
Meta: una sola fuente de verdad para la política (OpenAPI = `domain.PolicyDoc`), `GOWORK=off` seguro, recarga en caliente del motor y ubicaciones de canarios por defecto como conjunto de tokens (decisión del CISO, 2026-12-08).
Specs: `risk-scoring` Política versionada; `product-security` "Guardrails del agente"; `endpoint-detection` "Canarios".
- [x] 1.6b.1 Test primero: `agent/internal/adapters/wire` hace ida y vuelta JSON entre `contracts/gen/go` (`Policy`, `SignedEnvelope`, `EnvelopePayload`) y `domain.PolicyDoc` / `domain.Envelope`, y falla ante cualquier campo que no coincida
- [x] 1.6b.2 Actualizar el schema `Policy` de `shield.v1.yaml` (allowlist `{sha256, signer, path}`, `decay {half_life_seconds, window_seconds}`, topes por tipo, `canaries`) y regenerar con `bash scripts/gen.sh`
- [x] 1.6b.3 `agent/go.mod`: `require` y `replace` de `ransomware-shield/contracts/policyguard`; verificar `GOWORK=off go vet ./...` (no hay otro import entre módulos en agent ni server)
- [x] 1.6b.4 Test primero y `Engine.Reconfigure`: el pipeline recarga pesos, umbrales y decaimiento al aplicar una política válida, sin reinicio y conservando el estado acumulado de los tipos de señal que siguen existiendo
- [x] 1.6b.5 `policy_default.go`: ubicaciones de canarios como tokens `{USER_DOCUMENTS}`, `{USER_DESKTOP}`, `{USER_PICTURES}` (por cada perfil local), `{PUBLIC_DOCUMENTS}`, `{FIXED_DRIVE_ROOTS}` (discos fijos no de sistema), `{SMB_SHARES}` (shares que sirve el host); `policyguard` rechaza tokens desconocidos. Las carpetas sincronizadas con la nube siguen excluidas (1.23b)
Tests: `go test ./...` en `agent` y `contracts/policyguard`; `bash scripts/gen.sh` sin diff.

### PR 1.7 Replay de trazas y gate de FP (~320 líneas, depende de: 1.6)
Meta: trazas JSONL benignas y maliciosas como gate de CI.
Specs: `risk-scoring` "Calibración en piloto" (medición previa); `endpoint-detection` "Renombrado masivo".
- [x] 1.7.1 Crear `agent/internal/app/replay.go` que lee `agent/testdata/traces/*.jsonl` a señales con timestamps
- [x] 1.7.2 Crear trazas benignas: backup, Windows Update, compilación, extracción 7-Zip, sync de OneDrive
- [x] 1.7.3 Crear traza maliciosa sintética (canario; shadow delete + masiva + ráfaga)
- [x] 1.7.4 Test gate: 0 Critical en benignas y Critical en la maliciosa; falla el CI si cambia
Tests: el replay corre en ubuntu.

### PR 1.7b Familias de corroboración (~120 líneas, depende de: 1.7)
Meta: el score cuenta familias de señal, no tipos. Critical exige 2 familias distintas o un canario; una familia sola topa en High (decisión del CISO, 2026-12-08). Las trazas benignas realistas (build y sync de OneDrive con escritura masiva Y ráfaga de extensión del mismo proceso) se quedan en el gate.
Specs: `risk-scoring` "Corroboración por familias de señal" (delta de este slice); design §4.3.
- [x] 1.7b.1 Test primero: mapa tipo a familia, una familia sola (masiva + ráfaga x100) queda en High, actividad de archivos + nota de rescate llega a Critical, sabotaje solo no llega
- [x] 1.7b.2 `Family` y `SignalType.Family()` en `signal.go` (fijas en el código, no en la política); `Engine.Evaluate` combina tipos dentro de la familia (tope = el mayor de sus tipos) y exige >= 2 familias o canario para Critical
- [x] 1.7b.3 Trazas: `benign_compilation` y `benign_onedrive_sync` emiten ambos tipos de `file_activity` desde el mismo proceso; test que lo exige; el gate sigue en 0 Critical benignos y Critical en todas las maliciosas
- [x] 1.7b.4 Actualizar `design.md` §4.3 (el ejemplo con ráfaga pasa de 95 a 94) y agregar el requisito con 2 escenarios a `specs/risk-scoring/spec.md`
Tests: `go test ./internal/domain/... ./internal/app/...`.

### PR 1.8 Store bbolt: outbox, política, estado (~350 líneas, depende de: 1.6)
Meta: persistencia local que sobrevive reinicios.
Specs: `agent-enrollment` "Persistencia ante reinicio", "Entrega de eventos tras reconexión" (orden y dedupe); `risk-scoring` "Servidor inalcanzable".
- [x] 1.8.1 Test primero: reabrir el archivo conserva identidad, política y cola; 50 eventos salen en orden con UUID estable
- [x] 1.8.2 Crear `agent/internal/adapters/store/` (bbolt: buckets outbox, policy, state, identity)
- [x] 1.8.3 Implementar `EventSink` respaldado por outbox con reintento y marca de enviado
- [x] 1.8.4 `PolicyStore` que re-verifica la política al cargar (usa `ApplyPolicy` de 1.5b: firma y guardrails)
Tests: `go test ./internal/adapters/store/...` (puro Go, corre en ubuntu).

### PR 1.8b Auditoría local del agente (~300 líneas, depende de: 1.8, 1.5b)
Meta: registro local append-only y encadenado que sobrevive al servidor, y reporte al servidor por el outbox.
Specs: `product-security` "Guardrails del agente" (rechazo auditado y reportado, "Replay"); `agent-enrollment` "Persistencia ante reinicio".
- [x] 1.8b.1 Test primero: `policy_rejected_guardrail` queda en bbolt con hash encadenado; no existe API de borrado; reabrir conserva; una cadena alterada se detecta
- [x] 1.8b.2 Crear `agent/internal/adapters/store/audit.go` (bucket `audit`, append-only, `prev_hash`, tamaño acotado con rotación que conserva la cabecera de la cadena)
- [x] 1.8b.3 Puerto `AuditLog` en `ports` y fake; `ApplyPolicy` y el pipeline lo usan (pipeline: `policy_applied`, `would_have_acted`, `agent_tamper`; el rechazo por guardrail lo audita el store)
- [x] 1.8b.4 Publicar cada entrada como `evt.<agent>.audit` por el outbox (encolado sin red, orden y dedupe de 1.8)
- [x] 1.8b.5 Agregar al OpenAPI el tipo `AuditEvent` (E1: `policy_rejected_guardrail`; los kinds de E2 `policy_reduction_applied`, `command_rejected`, `isolate_without_local_evidence`, `breakglass_used` los suma cada slice que los emite) y regenerar
Tests: `go test ./internal/adapters/store/...` (puro Go, ubuntu).

## 3. Pista B: servidor

### PR 1.9 Esqueleto `shieldd`, migraciones base y arnés de integración (~380 líneas, depende de: 1.1)
Meta: binario con subcomandos, salud, config con error claro y Postgres de test.
Specs: `control-plane-deployment` "Variable obligatoria faltante", "Salud y guía"; `tenant-management` base.
- [x] 1.9.1 Crear `server/cmd/shieldd/main.go` con subcomandos `api|ingest|worker|migrate|pki` (solo `api` y `migrate` activos)
- [x] 1.9.2 Crear `server/internal/app/config.go`: lee env, falla nombrando la variable faltante
- [x] 1.9.3 Crear endpoint `/healthz` y `/readyz` (chequea Postgres)
- [x] 1.9.4 Crear `server/migrations/0001_base.sql` (goose): roles `shield_owner` y `shield_app`, tablas `tenants`, `users`, `hosts`
- [x] 1.9.5 Crear arnés `server/internal/testutil/pg.go` con testcontainers-go (tag `integration`)
- [x] 1.9.6 Test: config sin `POSTGRES_PASSWORD` ni `POSTGRES_PASSWORD_FILE` falla con el nombre de la variable (la resolución de secretos está en 1.9b); migrate aplica sobre Postgres real
Tests: unit de config en CI; integración con Docker en CI ubuntu.

### PR 1.9b Secretos por archivo `*_FILE` y arranque seguro (~300 líneas, depende de: 1.9)
Meta: en producción ningún secreto viaja por variable de entorno.
Specs: `product-security` "Secretos del plano de control" ("Master key en variable de entorno", "Archivo secreto con permisos amplios"); design §18.5, ADR 17.
- [x] 1.9b.1 Test primero: con `SHIELD_ENV=production`, `SHIELD_MASTER_KEY` en el entorno no arranca y el mensaje dice usar `SHIELD_MASTER_KEY_FILE`; un archivo legible por otros no arranca y nombra el archivo; con `*_FILE` válido arranca; en `dev` se permite el entorno con advertencia
- [x] 1.9b.2 Crear `server/internal/app/secrets.go`: resuelve `X_FILE` para `SHIELD_MASTER_KEY`, `POSTGRES_PASSWORD`, `SMTP_PASSWORD`, `ABUSECH_AUTH_KEY`, `ANTHROPIC_API_KEY`, `PUSH_*` y `AUDIT_S3_*`; recorta el salto de línea final; nunca loguea valores
- [x] 1.9b.3 Chequeo de permisos del archivo (`0400` o `0600`, dueño del proceso) y del directorio de secretos
- [x] 1.9b.4 Actualizar `config.go`: errores que nombran la variable o el archivo
- [x] 1.9b.5 Test: `/readyz` y los logs no exponen valores de secretos
Tests: unit con `t.TempDir()` y `os.Chmod` (chequeo de permisos con `//go:build !windows`).

### PR 1.10 Migraciones E1 restantes y RLS forzada (~330 líneas SQL, depende de: 1.9)
Meta: todo el esquema E1 con RLS forzada.
Specs: `tenant-management` "Aislamiento de datos por RLS".
- [x] 1.10.1 Crear `server/migrations/0002_e1_schema.sql`: `enrollment_tokens`, `policies`, `allowlist_entries`, `signals` y `decisions` particionadas por mes, `incidents`, `incident_events`
- [x] 1.10.2 Crear `0003_rls.sql`: `ENABLE` y `FORCE ROW LEVEL SECURITY` + política `tenant_isolation` con `NULLIF(current_setting('app.tenant_id', true), '')` en cada tabla con `tenant_id`
- [x] 1.10.3 Función `SECURITY DEFINER` que devuelve solo `(tenant_id, id)` pendientes para jobs entre tenants
- [x] 1.10.4 `shield_app` sin `BYPASSRLS`
Tests: se cubren en 1.11.

### PR 1.11 Helper de tenant en transacción y suite RLS (~300 líneas, depende de: 1.10)
Meta: `WithTenantTx` (set_config local) y test que recorre el catálogo.
Specs: `tenant-management` "Acceso cruzado por ID", "Consulta sin contexto de tenant", "Test RLS automatizado".
- [x] 1.11.1 Test primero (integración): para cada tabla con `tenant_id` (descubierta por catálogo) un tenant A no lee ni escribe filas de B
- [x] 1.11.2 Crear `server/internal/adapters/postgres/tx.go` con `WithTenantTx(ctx, tenant, fn)` usando `set_config(..., true)`
- [x] 1.11.3 Test: sin contexto devuelve 0 filas y el insert falla; conexión reciclada no arrastra tenant
- [x] 1.11.4 Test: pedir por ID un incidente de otro tenant da "no encontrado"
Tests: `cd server && go test -tags=integration ./...`; gate de CI.

### PR 1.11b Auditoría inmutable base (~330 líneas, depende de: 1.11)
Meta: `audit_log` append-only con cadena de hash disponible desde E1, para cuatro ojos, bloqueos y publicación de políticas.
Specs: `incident-management` "Auditoría inmutable" ("Intento de borrar auditoría"); `product-security` "Cuatro ojos" (auditar solicitante y aprobador); `tenant-management` "Autenticación de usuarios" (bloqueo auditado).
- [x] 1.11b.1 Test primero (integración): UPDATE o DELETE sobre `audit_log` falla para `shield_app` y el intento queda registrado; la cadena `prev_hash` verifica; alterar una fila rompe la verificación; el test RLS de 1.11 sigue verde
- [x] 1.11b.2 Migración `*_audit_log.sql`: `audit_log` (`tenant_id` nulo para eventos de plataforma, `seq` por tenant, `actor_id`, `second_actor_id`, `action`, `target`, `source_ip`, `payload`, `prev_hash`, `hash`) con RLS; los eventos de plataforma solo los lee `platform_admin`
- [x] 1.11b.3 `REVOKE UPDATE, DELETE` y trigger que rechaza ambos
- [x] 1.11b.4 Crear `server/internal/adapters/postgres/audit.go`: `Append` dentro de la transacción de la acción (serializa por tenant con advisory lock) y `VerifyChain`
- [x] 1.11b.5 Registrar el intento rechazado (`audit_tamper_attempt`) en una transacción aparte
Tests: `cd server && go test -tags=integration ./...`.

### PR 1.12 Tenants, usuarios, roles y sesiones (~390 líneas, depende de: 1.11, 1.9b)
Meta: login con argon2id + TOTP, roles y sesiones revocables.
Specs: `tenant-management` "Tenants, usuarios y roles" (alta, acción sin permiso), "Autenticación de usuarios" (usuario desactivado).
- [x] 1.12.1 Test primero: rol `viewer` recibe 403 al marcar `protegido`; usuario desactivado es rechazado en la siguiente solicitud
- [x] 1.12.2 Crear `server/internal/domain/authz.go` (roles `owner|approver|analyst|viewer`, `platform_admin`)
- [x] 1.12.3 Crear `server/internal/adapters/postgres/users.go` y `sessions` (argon2id, `totp_secret_enc` con la master key leída por `*_FILE`, 1.9b)
- [x] 1.12.4 Crear `server/internal/app/auth.go` y handlers `POST /api/v1/auth/login`, `/logout`, alta de usuario; `shieldd tenant create` para `platform_admin`
- [x] 1.12.5 Middleware: cookie `__Host-`, CSRF en mutaciones, expiración y revocación
Tests: unit de authz y de middleware; integración de login contra Postgres.
Nota: PR 1.12 se entregó en dos commits: (1/2) roles, RLS de tenants y almacén de usuarios auditado (1.12.2, 1.12.3 parcial); (2/2) login argon2id, sesiones revocables, middleware y CLI (1.12.1, 1.12.3 cifrado, 1.12.4, 1.12.5).

### PR 1.12b TOTP para todos los roles, bloqueo y re-autenticación (~370 líneas, depende de: 1.12, 1.11b)
Meta: nadie entra sin TOTP, la fuerza bruta no sirve ni como DoS, y existe un step-up de TOTP para las acciones sensibles.
Specs: `tenant-management` "Autenticación de usuarios" ("Primer login sin TOTP", "Fuerza bruta sobre una cuenta", "Muchas cuentas desde una IP"); `product-security` "Cuatro ojos" (re-autenticación TOTP); design §18.4; threat-model CP-1, CP-7.
- [x] 1.12b.1 Test primero: primer login de CUALQUIER rol (incluido `platform_admin`, sin atajo) obliga a enrolar TOTP antes de ver datos; 5 fallos seguidos de contraseña o TOTP bloquean 15 min y se audita; otro owner desbloquea antes; 10 intentos por minuto desde una IP responden "demasiados intentos" sin evaluar credenciales
- [x] 1.12b.2 Crear `server/internal/app/lockout.go`: contadores por cuenta (Postgres) y por IP (ventana en memoria), con reloj inyectado
- [x] 1.12b.3 Handlers: enrolar TOTP, `POST /users/{id}/unlock` (owner) y reset de TOTP por otro owner, auditados con 1.11b
- [x] 1.12b.4 Primitiva `RequireRecentTOTP(ctx, user)` (step-up, código de un solo uso por acción) para cuatro ojos, kill switch y liberación
- [x] 1.12b.5 Emitir el evento de dominio `owner_changed` (alta, baja, email anterior y nuevo) para el aviso de E2 (2.13c)
- [x] 1.12b.6 `shieldd user reset-totp` para `platform_admin` (owner único sin TOTP, con verificación de identidad fuera de banda) y `docs/runbooks/totp-reset.md`
Tests: unit con reloj inyectado; integración Postgres.
Nota: Limitador por IP en memoria y por proceso; pasar a compartido si hay más de una réplica de `api`. La IP del cliente solo se toma de `X-Forwarded-For` si el peer está en `SHIELD_TRUSTED_PROXIES` (CIDRs, vacío por defecto).

### PR 1.13 PKI y firmas por tenant (~380 líneas, depende de: 1.9, 1.9b)
Meta: CA, certs de agente, claves Ed25519 de tenant cifradas en reposo.
Specs: `agent-enrollment` "Canal mTLS saliente" (certificado revocado); soporte para firmas de `risk-scoring`.
- [x] 1.13.1 Test primero: emisión y verificación de cert de 30 días con SAN `urn:shield:tenant:<t>:agent:<a>`; revocado se rechaza (certs de test generados con `crypto/x509`)
- [x] 1.13.2 Crear `server/internal/adapters/pki/` (CA raíz, CA emisora, cifrado con la master key de 1.9b)
- [x] 1.13.3 Crear `shieldd pki init` y `pki init --dev`; guardar en `SHIELD_SECRETS_DIR`
- [x] 1.13.4 Crear `server/internal/adapters/pki/signing.go`: Ed25519 por tenant, `kid`, sobre `{payload, sigs[]}` compatible con 1.5 (una firma en el MVP)
- [x] 1.13.5 Test de compatibilidad: sobre firmado por el servidor verifica con `agent/internal/domain` (vía `contracts` o vector fijo en `testdata`)
Tests: unit; vector de prueba compartido sin que agent y server se importen.

### PR 1.13b Rotación de la master key y CA raíz fuera de línea (~350 líneas, depende de: 1.13, 1.12)
Meta: `shieldd secrets rotate-master`, raíz exportada fuera del servidor y runbook de secretos.
Specs: `product-security` "Secretos del plano de control" ("Rotación de la master key"); design §18.5; threat-model CP-6.
- [x] 1.13b.1 Test primero: cada valor cifrado guarda la versión de la clave; tras rotar, todo queda re-cifrado con la nueva, la vieja ya no descifra y los agentes siguen conectando (certificados y firmas intactos)
- [x] 1.13b.2 Formato de valor cifrado versionado (`v<N>:...`) en TOTP de usuarios, claves de tenant y CA emisora, con migración de datos
- [x] 1.13b.3 `shieldd secrets rotate-master` (transaccional y reanudable)
- [x] 1.13b.4 `shieldd pki init` exporta la CA raíz a un medio externo y la borra del servidor; `/readyz` y `shieldd doctor` advierten si la encuentran en `SHIELD_SECRETS_DIR` (`C:\ProgramData\Shield\secrets` en Windows, `deploy/secrets/` en la alternativa Linux)
- [x] 1.13b.5 Crear `docs/runbooks/secrets.md` (rotación de master key, contraseña de base, claves de API y SMTP; backup cifrado con `age` con la clave privada fuera del servidor)
Tests: integración Postgres; unit del formato versionado.

### PR 1.14 NATS: cuentas por tenant y emisor de JWT (~380 líneas, depende de: 1.13)
Meta: modo operador, cuenta por tenant y JWT de usuario con permisos por subject.
Specs: `tenant-management` "Atribución por credencial"; `control-plane-deployment` "Bus no disponible" (base).
- [x] 1.14.1 Test primero (integración, NATS real): agente del tenant A no publica ni suscribe en subjects de B ni de otro agente
- [x] 1.14.2 Crear `server/internal/adapters/natsx/accounts.go`: alta de cuenta por tenant, cuenta `SHIELD`
- [x] 1.14.3 Crear emisor de JWT de usuario para nkey pública con permisos `evt.<agent>.*`, `hb.<agent>`, `rpc.*`, `cmd.<agent>`, `ctl.broadcast`
- [x] 1.14.4 Crear config base de NATS en `deploy/nats/nats.conf` (resolver, JetStream)
- [x] 1.14.5 Si el resolver en modo operador falla [NV], registrar el hallazgo y evaluar auth callout (decisión en el PR)
  - Hallazgo [NV] resuelto (2026-12-09): el resolver `full` en modo operador funciona con nats-server 2.15.3 (imagen fijada por digest). Las cuentas se registran en caliente con `$SYS.REQ.CLAIMS.UPDATE` desde un usuario de la cuenta de sistema, y el test de integración corre contra `deploy/nats/nats.conf` real. No hace falta auth callout. Pendiente fuera de este PR: wss a través de Caddy (design 04).
Tests: `go test -tags=integration` con testcontainers NATS.

### PR 1.15 Enrolamiento: tokens y endpoint (~390 líneas, depende de: 1.2, 1.12, 1.13, 1.14)
Meta: token de un solo uso, endpoint `agent/enroll` y respuesta completa.
Specs: `agent-enrollment` "Enrolamiento con token de un solo uso" ("exitoso", "reutilizado o vencido").
- [x] 1.15.1 Test primero: segundo uso del token falla; token vencido falla; host no se crea en ambos
- [x] 1.15.2 Crear `enrollment_tokens` repo con `UPDATE ... SET used_at` atómico y TTL 72 h (hash guardado)
- [x] 1.15.3 Handler `POST /api/v1/agent/enroll`: firma cert del CSR, JWT NATS, política firmada, secreto break-glass, `agents_url`, `server_ips`
- [x] 1.15.4 Handler web: `POST /api/v1/enrollment-tokens` (uno o lote de N en CSV)
- [x] 1.15.5 Test: enrolamiento concurrente con el mismo token deja un solo host
Tests: integración Postgres + PKI.

### PR 1.15b Aprovisionamiento del tenant y ajustes del enrolamiento (~350 líneas, depende de: 1.15, 1.13b, 1.14, 1.34)
Meta: que un tenant recién creado pueda enrolar agentes de punta a punta, sin pasos manuales.
Specs: `agent-enrollment` "Enrolamiento exitoso"; `tenant-management` alta de tenant; `product-security` "Secretos del plano de control".
- [ ] 1.15b.1 Test primero: `shieldd tenant create` deja la clave Ed25519 sellada en `tenant_keys`, la cuenta NATS publicada y la política v1 firmada; un enrolamiento inmediato responde 200 (hoy responde 503 hasta que existan)
- [ ] 1.15b.2 Secreto break-glass guardado SELLADO con la master key (AAD: tenant, agente y propósito), no solo como hash, para que el servidor pueda calcular el código HMAC del design §9.4; nunca se vuelve a devolver después del enrolamiento
- [ ] 1.15b.3 La respuesta de `POST /agent/enroll` se arma con los tipos generados de `contracts/gen/go` (o un test que la decodifica en modo estricto con esos tipos), para que servidor y agente no diverjan
- [ ] 1.15b.4 `SHIELD_SECRETS_DIR`, `SHIELD_AGENTS_URL` y `SHIELD_PUBLIC_IPS` pasan a `config.go` con validación; en producción, faltar una es error de arranque y no un endpoint que no se registra en silencio
- [ ] 1.15b.6 El alta del tenant escribe las credenciales NATS de servicio del tenant (`<tenant-uuid>.creds` en `SHIELD_NATS_CREDS_DIR`) que usan `ingest` y `worker`, y las incluye como objetivo de la rotación de la master key si quedan selladas. Permisos: `0600` en Linux; en Windows, ACL sin herencia con lectura solo para `NT SERVICE\shield-ingest` y `NT SERVICE\shield-worker`, por SID (design §19.4; el chequeo de ACL entra en 1.34u)
- [ ] 1.15b.7 Crear `docs/runbooks/deploy.md` en español para Windows Server 2022/2025 (referencia, design §19): DNS de los dos subdominios, prerrequisitos, firewall 80/443, secretos en `C:\ProgramData\Shield\secrets` con ACL por SID, `pki init --root-export` a un medio extraíble, migraciones, alta del primer tenant y owner y verificación. Si 1.34z todavía no está, documenta los pasos manuales equivalentes y 1.34z.6 lo pasa al instalador. La alternativa Linux queda en un apéndice corto (`docker compose up`)
- [ ] 1.15b.5 Cubre 1.34.8 y 1.34.9: `POSTGRES_PASSWORD` solo para `migrate`, `tenant` y `user`; el bootstrap escribe los archivos públicos de NATS en `deploy/nats/auth/`
Tests: integración Postgres + NATS.

### PR 1.16 Ingest de eventos (~380 líneas, depende de: 1.10, 1.14)
Meta: stream `EVENTS`, consumidor durable, validación y atribución por credencial.
Specs: `tenant-management` "Evento con tenant falso"; `agent-enrollment` "Reconexión" (dedupe); `control-plane-deployment` "Caída del bus".
- [x] 1.16.1 Test primero: evento con `tenant_id` ajeno se rechaza o cae en el tenant del subject y queda registro; mismo `Nats-Msg-Id` no duplica
- [x] 1.16.2 Crear stream `EVENTS` por cuenta (archivo, `max_age` 7 d, 1 GB, ventana de duplicados 2 min) y consumidor `ingest` (ack explícito, `max_deliver` 10)
- [x] 1.16.3 Crear `server/internal/app/ingest.go`: valida esquema (usa `contracts/gen/go`), persiste `signals` y `decisions` en `WithTenantTx`
- [x] 1.16.4 Si Postgres o NATS no están, responder error transitorio y no hacer ack
Tests: integración con NATS y Postgres reales.

### PR 1.17 Heartbeat, distribución de política y `heartbeat_lost` (~340 líneas, depende de: 1.16)
Meta: `hb.*`, `rpc.policy.get`, versión aplicada, hosts sin contacto.
Specs: `agent-enrollment` "Heartbeat" (heartbeat perdido), "Distribución de política" (nueva versión).
- [x] 1.17.1 Test primero: N heartbeats perdidos marcan "sin contacto" y registran la señal; `policy_version_applied` se actualiza
- [x] 1.17.2 Responder `hb.<agent>` con `server_time`, `policy_version`, `killswitch_epoch`, `pending_cmds`, `server_ips`
- [x] 1.17.3 Responder `rpc.policy.get` con el sobre firmado de la versión vigente
- [x] 1.17.4 Cron del worker: marca hosts mudos y crea señal `heartbeat_lost` del lado servidor
- [x] 1.17.5 `server/internal/app/worker.go` esqueleto con `shieldd worker`
Tests: integración con reloj inyectado.

### PR 1.18 Incidentes (~380 líneas, depende de: 1.16)
Meta: máquina de estados, un solo incidente abierto por host, sombra, clasificación.
Specs: `incident-management` "Ciclo de vida" (apertura, señal adicional, incidente en sombra), "Clasificación manual".
- [ ] 1.18.1 Test primero: estados `open, contained, resolved, false_positive`; segundo High agrega al incidente existente
- [ ] 1.18.2 Crear `server/internal/domain/incident.go` (máquina de estados pura)
- [ ] 1.18.3 En ingest, abrir o actualizar incidente al llegar `decision` High o Critical; marca `shadow` y "habría aislado"
- [ ] 1.18.4 Repo `incident_events` (línea de tiempo) y handler de clasificación con nota
- [ ] 1.18.5 Falso positivo devuelve sugerencia de allowlist
Tests: unit de la máquina de estados; integración del flujo decision a incidente.

### PR 1.18b Ingesta de auditoría del agente y alerta de guardrail (~300 líneas, depende de: 1.16, 1.11b, 1.8b)
Meta: el servidor registra lo que el agente rechaza o acepta, y alerta si un sobre firmado viola los guardrails.
Specs: `product-security` "Guardrails del agente" (rechazo reportado); design §18.1 (alerta de prioridad alta, posible compromiso o bug).
- [ ] 1.18b.1 Test primero: `policy_rejected_guardrail` crea una alerta de prioridad alta del tenant; el mismo `Nats-Msg-Id` no duplica
- [ ] 1.18b.2 Migración `*_agent_audit.sql`: `agent_audit_events` y `platform_alerts` con RLS
- [ ] 1.18b.3 En el ingest, enrutar `evt.<agent>.audit` a esas tablas y asentar `agent_policy_rejected` en `audit_log` (1.11b)
- [ ] 1.18b.4 `GET /alerts` y marcar leída
Tests: integración con NATS y Postgres.

### PR 1.19 API de lectura de hosts e incidentes (~270 líneas, depende de: 1.18)
Meta: REST de lectura con permisos. Marcar `protegido` y la allowlist son cambios de política: una persona con TOTP en E1 (1.20b), cuatro ojos en E2 (2.6g).
Specs: `incident-management` "Ciclo de vida" (consulta); `tenant-management` "Acción sin permiso".
- [ ] 1.19.1 Test primero: `viewer` lee hosts e incidentes de su tenant y no los de otro; usuario sin sesión recibe 401
- [ ] 1.19.2 Handlers `GET /hosts` y `GET /hosts/{id}` (incluye etiqueta `protegido` vigente y pendiente)
- [ ] 1.19.3 Handlers `GET /incidents`, `GET /incidents/{id}` con señales, score y acción "habría"
- [ ] 1.19.4 `GET /allowlist` (lectura)
Tests: integración con RLS y roles.

### PR 1.20 Publicar política firmada: servicio (~340 líneas, depende de: 1.17, 1.19, 1.4b, 1.11b)
Meta: versión N+1 firmada, `ctl.broadcast`, rollback. Solo lo invoca el servicio de cambios (1.20b en E1; cuatro ojos en E2).
Specs: `agent-enrollment` "Nueva versión"; `incident-management` "la etiqueta viaja por política"; `product-security` "Guardrails del agente" (el servidor no firma lo que el agente rechazaría).
- [ ] 1.20.1 Test primero: `PublishPolicy` crea la versión N+1 firmada (`sigs[0]`) y emite `ctl.broadcast` con `policy_version`; una política que viola `policyguard.Validate` NO se firma y el error nombra la regla
- [ ] 1.20.2 Crear el servicio `PublishPolicy(ctx, tenant, body, change)`: valida con `policyguard`, firma con el Ed25519 del tenant, guarda e incluye `change.requested_by` y `change.approved_by` (vacío en E1) en el payload; `GET /policies`
- [ ] 1.20.3 Incluir `host_overrides.protected` y `allowlist` en el cuerpo de la política generada
- [ ] 1.20.4 Rollback = nueva versión con el cuerpo anterior (entra por el servicio de cambios: una persona con TOTP en E1, cuatro ojos en E2)
- [ ] 1.20.5 Rechazar `auto_response_enabled` en E1 (movido desde 1.19)
- [ ] 1.20.6 Auditar cada publicación en `audit_log`
Tests: integración; el sobre verifica con el dominio del agente (vector compartido de 1.13).

### PR 1.20b Cambios de política con una persona: TOTP y auditoría (~330 líneas, depende de: 1.20, 1.12b, 1.11b)
Meta: allowlist, `protegido` y demás cambios de política los aplica UNA persona con TOTP y quedan auditados. En E1 el agente solo observa (sombra), así que estos cambios solo mueven lo que "habría" pasado. Cuatro ojos entra en E2 (2.6e a 2.6g).
Specs: `product-security` "Cambios de política con una persona en sombra"; `incident-management` "Etiqueta `protegido`" (inmediata con TOTP y auditoría en E1), "Marcar falso positivo"; `web-console` "Gestión de protegido" ("Rol sin permiso"); `tenant-management` "Acción sin permiso".
- [ ] 1.20b.1 Test primero: `owner` marca `protegido` con TOTP y sale la política N+1 firmada y auditada; sin TOTP vigente no cambia nada; `viewer` recibe 403; `analyst` puede pedir una entrada de allowlist desde un falso positivo
- [ ] 1.20b.2 Servicio `ChangePolicy` detrás de la interfaz `ChangeGate`: en E1 la implementa `SinglePersonGate` (`RequireRecentTOTP` de 1.12b, `policyguard.Validate`, `PublishPolicy`, auditoría); en E2 se cambia por `FourEyesGate` (2.6e). Flag `FOUR_EYES_ENFORCED=false` en E1
- [ ] 1.20b.3 `POST /policies`, `PUT /hosts/{id}/protected` y CRUD de `allowlist_entries` (SHA-256 o firmante, razón, vencimiento) arman el cuerpo y llaman a `ChangePolicy`
- [ ] 1.20b.4 Rechazar en el servidor ítems sin SHA-256 ni firmante y rutas en ubicaciones escribibles por el usuario (`policyguard.Validate`)
- [ ] 1.20b.5 El falso positivo devuelve la sugerencia de allowlist como pedido prearmado
- [ ] 1.20b.6 Auditar quién cambió qué (`audit_log`, 1.11b) y agregar las rutas al OpenAPI
Tests: integración con RLS y roles.

## 4. Pista D: sensores Windows

### PR 1.21 Wrapper ETW, sesión (~380 líneas, depende de: 1.6)
Meta: sesión en tiempo real `RansomwareShield-RT` sin CGO.
Specs: `endpoint-detection` "Falla de un sensor" (sesión cortada), "Consumo de recursos".
- [x] 1.21.1 Crear `agent/internal/adapters/windows/etw/session.go` (`//go:build windows`): `StartTrace`, `EnableTraceEx2`, `OpenTrace`, `ProcessTrace` con `syscall.NewCallback` (más limpieza de sesión huérfana por nombre, `StopByName`)
- [x] 1.21.2 `FlushTimer` de 1 s, buffers acotados (64 KB x 4..16), cierre ordenado
- [x] 1.21.3 Detección de sesión caída: recrearla y emitir señal `agent_tamper` (`Supervise`, probado con sesión falsa)
- [ ] 1.21.4 Test de integración (tag `integration`, runner Windows con admin): crear sesión, recibir eventos de prueba, matar la sesión y ver recreación
  - Nota: escritos y compilan (`go vet -tags=integration`). En el shell del implementador (sin elevación) se saltan con `StartTrace: Acceso denegado`. Falta correrlos con admin (o en el job de 1.21.5).
- [x] 1.21.5 Agregar al CI el job windows de integración (se dispara solo con cambios en `agent/internal/adapters/windows/**`)
Tests: `go test -tags=integration ./internal/adapters/windows/etw/...`.

### PR 1.22 ETW: parsing de Kernel-File y Kernel-Process (~380 líneas, depende de: 1.21)
Meta: eventos crudos a estructuras tipadas. Los [NV] del design se confirman acá.
Specs: `endpoint-detection` "Telemetría de actividad de archivos".
- [x] 1.22.1 Test primero con bytes de muestra para create, write, rename y delete (fixtures SINTÉTICOS armados según el esquema; no hay captura real porque el shell no es admin)
- [x] 1.22.2 Crear `etw/kernelfile.go` (GUID `{EDD08927-9CC4-4E65-B970-C2560FB5C289}`, keywords e IDs verificados en esta máquina con `logman` y `wevtutil gp`)
- [x] 1.22.3 Crear `etw/kernelprocess.go` (inicio de proceso, PID, imagen)
- [x] 1.22.4 [NV] resueltos, para el comentario del PR:
  - GUID Kernel-Process = `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}` [V local, `wevtutil gp`]. Keyword `0x10` PROCESS; ProcessStart id 1 (versiones 0 a 4), ProcessStop id 2 (0 a 3).
  - Kernel-File [V local]: keywords `0x10` FILENAME, `0x20` FILEIO, `0x80` CREATE, `0x100` READ, `0x200` WRITE, `0x400` DELETE_PATH, `0x800` RENAME_SETLINK_PATH, `0x1000` CREATE_NEW_FILE. Ids: 10 NameCreate, 12 Create, 16 Write, 26 DeletePath, 27 RenamePath, 28 SetLinkPath, 30 CreateNewFile. Máscara usada: `FileKeywords` = 0x10|0x80|0x200|0x400|0x800|0x1000 (sin READ).
  - Hallazgo: Write NO trae ruta; hay que mapear FileObject/FileKey desde Create/NameCreate (el parser lo hace, con mapas acotados). Close no se habilita, por eso los mapas se reinician al llenarse.
  - Línea de comandos NO está en ProcessStart; sigue en 1.25 con `NtQueryInformationProcess`.
  - Sin verificar en esta máquina: layouts de payload (el manifiesto no lista templates) y costo de CPU del 2 %. Test `TestRealEventsParseIntoTypedFileAndProcessEvents` (tag `integration`) los confirma con admin; no pudo correrse (Acceso denegado, shell sin elevación).
Tests: parsing en tests unit con `//go:build windows`; integración real con archivo temporal.

### PR 1.23 Sensor de canarios (~390 líneas, depende de: 1.6, 1.22)
Meta: despliegue, rotación, restauración y detección con PID.
Specs: `endpoint-detection` "Canarios" (los 3 escenarios); `risk-scoring` "Canario tocado".
- [x] 1.23.1 Test primero (fake): proceso no permitido modifica canario genera `canary_modified`; allowlisted no; borrado genera señal y redespliegue
- [x] 1.23.2 Crear `agent/internal/app/canary.go` (lógica pura: nombres `!0...`, rotación 30 días, ubicaciones) (hecho en `adapters/windows/canary`, paquete propio, sin tocar `app`)
- [x] 1.23.3 Crear `adapters/windows/canary/` (docx/xlsx/pdf válidos, `NOT_CONTENT_INDEXED`, Documentos, Escritorio, Imágenes, raíces, shares)
- [x] 1.23.4 Atribución de PID con Kernel-File; respaldo `ReadDirectoryChangesW` y verificación de hash cada 60 s (Kernel-File via `FromETW`, `DirWatcher` ReadDirectoryChangesW sin ETW con dedupe, hash cada 60 s)
- [ ] 1.23.5 Caso share: modificación por `System` (PID 4) emite `canary_share_remote` sin aislar el host (pendiente: no pedido en esta entrega)
- [ ] 1.23.6 Test de integración Windows: canario real escrito por un proceso de prueba, señal en < 2 s
Nota (CISO, 2026-12-08): la política trae las ubicaciones como tokens (`{USER_DOCUMENTS}`, `{USER_DESKTOP}`, `{USER_PICTURES}` por cada perfil local, `{PUBLIC_DOCUMENTS}`, `{FIXED_DRIVE_ROOTS}`, `{SMB_SHARES}`) y ESTE sensor los resuelve a rutas reales en el host (1.6b.5 los define y valida). Un token sin resolución se omite y se reporta, nunca deja la lista vacía.
Tests: unit de `app/canary.go` en Linux; integración con tag.

### PR 1.23b Canarios fuera de carpetas sincronizadas (~320 líneas, depende de: 1.23)
Meta: nunca un canario en OneDrive, Google Drive ni Dropbox; ubicación alternativa y retiro sin señal.
Specs: `endpoint-detection` "Canarios fuera de carpetas sincronizadas con la nube" ("Documentos redirigido a OneDrive", "Sincronización activada después"); `product-security` "Guardrails del agente" (la lista de ubicaciones nunca queda vacía); threat-model AG-7.
- [x] 1.23b.1 Test primero (fake): perfil con Documentos y Escritorio dentro de OneDrive no recibe canarios ahí, recibe uno en la raíz del perfil y reporta las ubicaciones omitidas; si una carpeta pasa a sincronizarse, el siguiente escaneo retira el canario sin emitir señal
- [x] 1.23b.2 Crear `agent/internal/app/syncroots.go` (lógica pura: omitir, alternar, reportar) (hecho en `adapters/windows/canary/syncroots.go`)
- [x] 1.23b.3 Crear `adapters/windows/canary/syncroots.go`: detección por `SyncRootManager` (Cloud Files API), cuentas de OneDrive en el registro, `info.json` de Dropbox y unidad virtual de Google Drive [NV] (Google Drive [NV]; solo hives cargados para OneDrive por perfil)
- [x] 1.23b.4 Escaneo periódico cada 5 min y al cambiar una raíz de sincronización (`Maintain` re-evalua las raices en cada pasada de `Run`)
- [x] 1.23b.5 El retiro deliberado se marca en el estado antes de borrar, para que el sensor no emita `canary_modified`
- [ ] 1.23b.6 Reportar `canary_locations_skipped` en el heartbeat (`SkippedLocations()` listo; el cableado al heartbeat es de 1.30)
- [ ] 1.23b.7 Test de integración Windows (tag `integration`) con una raíz de sincronización simulada (pendiente: requiere admin)
Tests: lógica en Linux; integración con tag.

### PR 1.24 Actividad de archivos (~350 líneas, depende de: 1.6, 1.22)
Meta: agregador por PID en ventanas de 10 s.
Specs: `endpoint-detection` "Renombrado masivo".
- [x] 1.24.1 Test primero: >= 200 escrituras/renombres en >= 5 carpetas en 10 s da `mass_file_modification`; >= 50 renombres a la misma extensión nueva da `extension_change_burst`; nota en >= 5 carpetas da `ransom_note_created`
- [x] 1.24.2 Crear `agent/internal/app/fileactivity.go` (agregador puro, parámetros de la política)
- [x] 1.24.3 Conectar al pipeline (señales con proceso y volumen) (adaptador `adapters/windows/fileactivity` emite señales por callback sin bloqueo; el cableado a Pipeline.Source espera a 1.6b/1.7)
- [x] 1.24.4 Agregar trazas al replay (1.7): ráfaga maliciosa y sync de OneDrive benigno
Tests: Linux, sin ETW.

### PR 1.25 Procesos y señales de sabotaje (~350 líneas, depende de: 1.6, 1.22)
Meta: detectar `vssadmin delete`, `bcdedit`, `wbadmin delete catalog`.
Specs: `endpoint-detection` "Borrado de copias de sombra", "Parada de servicio por administración legítima" (allowlist).
- [x] 1.25.1 Test primero: tabla de líneas de comando (variantes, mayúsculas, rutas) a señal `shadow_copy_delete_cmd`, `bcdedit_recovery_disabled`, `backup_catalog_delete_cmd`
- [x] 1.25.2 Crear `agent/internal/app/cmdmatch.go` (matcher genérico, sin cadenas de ataque; reglas en `agent/rules/sabotage.json`)
- [x] 1.25.3 Crear `adapters/windows/proc/` (línea de comandos con `NtQueryInformationProcess`, respaldo 4688)
- [ ] 1.25.4 Test de integración Windows: ejecutar `vssadmin list shadows` NO dispara y un comando equivalente de laboratorio sí (el borrado real queda en el laboratorio)
- [x] 1.25.5 Reglas de detección como datos firmados; el binario no contiene cadenas de ataque. Hecho: matcher genérico + `agent/rules/sabotage.json` (fuente) + sobre firmado `kind: rules` verificado con la clave de plataforma, `app.RulesManager` (carga desde el directorio de datos, conserva el último válido, recarga en caliente vía `Subscribe`/`proc.Sensor.SetRules`), topes anti-DoS. El transporte del bundle llega en 1.30
Tests: matcher en Linux; integración con tag.

### PR 1.26 Sonda de copias de sombra y eventos SCM (~300 líneas, depende de: 1.6)
Meta: `shadow_copy_count_drop` y `backup_service_stopped`.
Specs: `endpoint-detection` "Señales de sabotaje".
- [x] 1.26.1 Test primero (fake): conteo 5 a 0 da señal; servicio de backup en la lista permitida detenido por mantenimiento allowlisted no da señal
- [x] 1.26.2 Crear `adapters/windows/vss/` (WMI `Win32_ShadowCopy` cada 30 s)
- [x] 1.26.3 Crear `adapters/windows/svc/events.go` (SCM 7036/7040/7045 [NV] sobre lista configurable de servicios)
Tests: lógica en Linux; integración Windows con tag.
Nota: Reemplazar por WMI nativo (COM) en E2; hoy usa PowerShell por ruta absoluta.

### PR 1.27 Defender como señal (~280 líneas, depende de: 1.6)
Meta: `EvtSubscribe` a Defender Operational.
Specs: `endpoint-detection` "Defender como señal" ("detecta una amenaza", "Host sin Defender").
- [x] 1.27.1 Test primero: XML de eventos 1116/1117, 1123/1124, 5001, 5007 a `defender_detection`, `defender_cfa_block`, `defender_tamper`
- [x] 1.27.2 Crear `adapters/windows/evtlog/defender.go` con `EvtSubscribe`
- [x] 1.27.3 Si el canal no existe, reportar "Defender no disponible" y seguir
- [x] 1.27.4 Test de integración: host sin Defender (o canal deshabilitado) no frena el arranque
Tests: parser en Linux con XML de muestra.

### PR 1.28 Enriquecedor: hash y firmante (~330 líneas, depende de: 1.6, 1.22)
Meta: PID a imagen, SHA-256, Authenticode, caché y timeout.
Specs: `risk-scoring` Allowlist (hash o ruta firmada); `endpoint-detection` "Proceso allowlisted toca un canario".
- [x] 1.28.1 Test primero: caché por FileId + fecha; timeout de 300 ms deja "no permitido"
- [x] 1.28.2 Crear `agent/internal/app/enrich.go` (caché y política de timeout, puro)
- [x] 1.28.3 Crear `adapters/windows/proc/hash.go` y `signer.go` (`WinVerifyTrust`), salteando archivos > 100 MB para el hash de intel
- [x] 1.28.4 Enriquecer también los procesos ya vivos al iniciar el agente
Tests: caché y timeout en Linux; `WinVerifyTrust` en integración Windows.
Límite conocido: imágenes de más de 100 MB no se hashean; quedan con `Unhashed` (`too_large`), nunca coinciden con una regla por hash y se pueden contar desde el feed de intel.

## 5. Agente instalable y canal (une pistas A, B y D)

### PR 1.29 Cliente de enrolamiento y claves DPAPI (~350 líneas, depende de: 1.8, 1.15)
Meta: el agente se enrola y guarda identidad cifrada.
Specs: `agent-enrollment` "Enrolamiento exitoso".
- [x] 1.29.1 Test primero: contra un servidor httptest, el cliente genera CSR, recibe respuesta, verifica la política firmada y borra el token
- [x] 1.29.2 Crear `agent/internal/app/enroll.go` (flujo del design §9.4)
- [x] 1.29.3 Crear `adapters/windows/svc/dpapi.go` (cifrado de clave TLS P-256 y seed nkey con DPAPI de máquina)
- [x] 1.29.4 Soportar `SERVER_URL` y `SERVER_CA_PIN` opcional
Tests: flujo en Linux con fake de cifrado; DPAPI en integración Windows.

### PR 1.30 Canal NATS del agente, outbox y heartbeat (~390 líneas, depende de: 1.8, 1.16, 1.17, 1.29)
Meta: `wss` + mTLS + JWT, envío de outbox y heartbeat cada 15 s.
Specs: `agent-enrollment` "Canal mTLS saliente", "Heartbeat", "Reconexión", "Reinicio sin red"; `control-plane-deployment` "Caída del bus".
- [x] 1.30.1 Test primero (integración, NATS real): 50 eventos encolados salen en orden y una sola vez; agente con cert revocado es rechazado. Hecho: 50 eventos con corte forzado del transporte (cola intacta offline, reenvío al volver, repetidos descartados por `Nats-Msg-Id`), subjects de otro agente denegados, JWT vencido y revocado rechazados, cert cliente de otra CA rechazado, y un test que verifica que ningún secreto llega a los logs
- [x] 1.30.2 Crear `adapters/natsx/channel.go` (conexión, reconexión, `Nats-Msg-Id` = UUID del evento). Hecho: `conn.go` (wss con mTLS, JWT de usuario y firma nkey con la seed sellada abierta solo al firmar, pin como en el enrolamiento, prefijo de inbox `_INBOX.<agente>`, reconexión sin buffer), `channel.go` (cola en orden, borra tras PubAck, backoff acotado), `wire.go` (outbox al shape de `contracts`)
- [x] 1.30.3 Heartbeat con versión de agente, de política, estado de sensores; aplicar `server_ips`. Hecho: cada 15 s con `sensor_degraded=N` por sensor y ubicaciones de canarios omitidas; `server_ips` solo si todas pasan validación (sin loopback, multicast ni link-local, máx. 16), si no se rechazan todas y se audita. El cableado de `SkippedLocations()` del sensor canario al estado del heartbeat queda para 1.31 (ensamblado del servicio)
- [x] 1.30.4 `rpc.policy.get`: pedir, verificar, aplicar atómico y reportar versión. Hecho: se pide cuando el heartbeat anuncia una versión mayor, se aplica con `PolicyStore.Apply` (firma con la clave del tenant, anti-replay, guardrails); un rechazo conserva la última buena y deja `policy_fetch_rejected` en la auditoría
- [x] 1.30.5 Verificar [NV] `nats.go` por WebSocket a través de Caddy; si falla, documentar el fallback TCP 4222
  - Hallazgo [NV] (2026-12-09): `nats.go` v1.56.0 funciona por `wss://` con mTLS (cert cliente de la CA de agentes), JWT de usuario y firma nkey, contra el listener WebSocket de nats-server 2.15.3 con TLS y `verify: true` (imagen fijada por digest). Verificado parcialmente: el salto a través de Caddy (`handle_path /nats`, terminación de mTLS y listener sin TLS) no se ejercitó aquí; queda para el smoke test del compose. El fallback TCP 4222 no hizo falta documentarlo: no hubo fallo
Tests: integración con testcontainers.

### PR 1.31 Servicio Windows y tamper (~380 líneas, depende de: 1.8b, 1.21, 1.23, 1.23b, 1.24 a 1.28, 1.30)
Meta: `shield-agent` como servicio que cablea todo.
Specs: `endpoint-detection` "Falla de un sensor", "Sin red", "Consumo de recursos".
- [ ] 1.31.1 Crear `agent/cmd/shield-agent/main.go` (servicio SCM, subcomandos `run`, `status`)
- [ ] 1.31.2 Crear `agent/internal/app/wire.go`: arma sensores, enriquecedor, score, decisor, outbox, canal; modo sombra forzado en E1
- [ ] 1.31.3 Emitir `agent_tamper` ante sensor caído y reportarlo en el heartbeat
- [ ] 1.31.4 Test de integración Windows: en sombra, ransim sintético da "habría aislado" y la red sigue normal
- [ ] 1.31.5 Directorios `Program Files` y `ProgramData` con ACL SYSTEM y Administrators
Tests: integración con tag; humo de arranque en CI windows.

### PR 1.32 Watchdog y CLI de estado (~300 líneas, depende de: 1.31)
Meta: dos servicios que se vigilan.
Specs: `host-isolation` "Resistencia a manipulación" (la parte de watchdog está acá aunque la spec sea E2; el reinicio no depende de WFP).
- [ ] 1.32.1 Test primero: el watchdog reinicia al agente caído y viceversa; heartbeat de named pipe cada 5 s
- [ ] 1.32.2 Crear `agent/cmd/shield-watchdog/main.go` y `agent/internal/app/watch.go`
- [ ] 1.32.3 Acciones de recuperación del SCM y DACL que niega stop a no SYSTEM
- [ ] 1.32.4 `shield-agent status` con versión, política, estado de sensores, conexión
Tests: integración Windows con tag.

### PR 1.33 Instalador MSI y desinstalación limpia (~350 líneas, depende de: 1.31, 1.32)
Meta: MSI con `SERVER_URL`, `ENROLL_TOKEN`, `SERVER_CA_PIN`; desinstalar limpia.
Specs: `agent-enrollment` "Desinstalación limpia".
- [ ] 1.33.1 Crear `agent/packaging/msi/` (WiX [NV licencia]) con propiedades y script de despliegue masivo con lote de tokens
- [ ] 1.33.2 Desinstalación borra servicio, canarios y (en E2) filtros del proveedor propio; regla de terceros intacta
- [ ] 1.33.3 Test de laboratorio (`lab/`): instalar, enrolar, desinstalar y verificar que no quedan servicio ni canarios
- [ ] 1.33.4 Probar temprano contra Defender con certificado autofirmado (riesgo del proposal) y anotar exclusiones necesarias
Tests: escenario de laboratorio; humo del build del MSI en CI windows.

### PR 1.33b Release con SBOM, lista de contenido del MSI y upgrade (~330 líneas, depende de: 1.33)
Meta: el release publica el SBOM, el MSI se arma desde una lista explícita y actualizar es instalar un MSI firmado (sin actualización remota).
Specs: `product-security` "Desarrollo seguro en CI" ("Release con SBOM"), "Sin actualización remota del agente" ("Actualización por GPO"), "Simulador ransim solo para laboratorio" (no entra al release); design §18.6, §18.7, ADR 16.
- [ ] 1.33b.1 Test primero: el job de contenido compara el MSI contra `agent/packaging/msi/files.txt` y falla si hay un archivo de más (por ejemplo un binario de `ransim`)
- [ ] 1.33b.2 Crear `.github/workflows/release.yml`: `permissions: contents: read` por defecto y escritura solo en el job de release; acciones fijadas por SHA; nunca compila con `-tags ransimlab`
- [ ] 1.33b.3 Generar el SBOM con `syft` y publicarlo junto con los artefactos del release
- [ ] 1.33b.4 Crear `agent/packaging/msi/files.txt` y armar el MSI solo con esa lista; el firmado OV/EV se hace fuera de las máquinas de desarrollo (S2, runbook de release)
- [ ] 1.33b.5 Test de laboratorio de upgrade: instalar vN, enrolar, instalar vN+1 con el MSI; el host conserva identidad, política cacheada y cola, y el heartbeat reporta la versión nueva
- [ ] 1.33b.6 Test: un tag de prueba (`workflow_dispatch` en modo dry-run) produce SBOM y no publica `ransim`
Tests: humo del release en CI windows; laboratorio.

## 6. Deploy, docs, laboratorio

Desde 2026-12-09 el despliegue de REFERENCIA es nativo en Windows Server 2022/2025 (1.34u a 1.34z, 1.34b, 1.34c; design §19). 1.34 queda como ALTERNATIVA Linux para otros clientes, y además sirve para CI (integración y E2E). Cada slice que suma un secreto `*_FILE` (por ejemplo 2.6b, 2.12, 2.13b, 2.19, 2.20) lo agrega también a `deploy/windows/secrets-acl.json` y a los archivos `.env` de servicio de Windows.

### PR 1.34 Deploy con docker compose: alternativa Linux (~330 líneas, depende de: 1.9, 1.9b, 1.15)
Meta: servidor completo desde `.env.example`, con secretos por archivo. Ya no es el despliegue de referencia (ver arriba).
Specs: `control-plane-deployment` "Despliegue alternativo con docker compose" ("Instalación limpia (alternativa)", "Variable obligatoria faltante (alternativa)"); `product-security` "Secretos del plano de control".
- [x] 1.34.1 Crear `deploy/docker-compose.yml` y `docker-compose.dev.yml` (caddy, nats, postgres, api, ingest, worker) con healthchecks y `secrets:` montados desde `deploy/secrets/` en `/run/secrets` con modo `0400`
- [x] 1.34.2 Crear `deploy/.env.example` solo con configuración no secreta y rutas `*_FILE` (variables del design §2); `deploy/secrets/README.md` con la lista de archivos secretos esperados
- [x] 1.34.3 Crear `deploy/caddy/Caddyfile` (agents.<dom> con client auth obligatorio, app.<dom> TLS normal, redirección HTTP)
- [x] 1.34.4 Dockerfile de `shieldd`
- [x] 1.34.5 CI: job que hace `docker compose config` y levanta el stack dev con humo de `/healthz` (solo CI; en local se validó `config -q`; workflow `deploy.yml`)
- [x] 1.34.6 Test: con `SHIELD_ENV=production` y la master key como variable de entorno, el contenedor `api` no arranca (1.9b) (solo CI: `deploy/test/prod-refuses-env-secret.sh`, necesita la imagen)
- [x] 1.34.7 `shieldd healthcheck` (GET `/healthz` en `SHIELD_LISTEN_ADDR`; la imagen distroless no tiene shell ni curl) y `/healthz` también en `ingest` y `worker`
- [ ] 1.34.8 `app.Load` exige `POSTGRES_PASSWORD` solo para `migrate`, `tenant` y `user`: `api`, `ingest` y `worker` no montan la contraseña del dueño de la base
- [ ] 1.34.9 Generar en el bootstrap los archivos públicos de NATS en `deploy/nats/auth/` (JWT del operador y cuenta de sistema, `RenderServerFiles`)
- [x] 1.34.10 `output: 'standalone'` en `web/next.config.ts` para la imagen `web` (lo reemplaza `output: 'export'` en 1.34y; compose pasa a servir el export desde Caddy)
- [ ] 1.34.12 Compose: montar `SHIELD_MASTER_KEY_PREVIOUS_FILE` solo durante una rotación y pasar `--root-export` en el flujo de `pki init` (la raíz sale del servidor, 1.13b)
- [ ] 1.34.11 Validar la sintaxis del Caddyfile en CI (`caddy validate` con la imagen fijada por digest). El header `X-Client-Cert-Sha256` ya está definido en design §19.5 y lo implementa 1.34v
Tests: `down` y `up` conservan datos; HTTP plano redirige.
Notas:
- El ejemplo de configuración se llama `deploy/env.example` (no `.env.example`): una regla de permisos de la sesión bloquea escribir rutas `.env*` y no se esquiva. Uso: `cp deploy/env.example deploy/.env`.
- Caddy escucha en 8080/8443 sin capacidades; compose publica 80/443. La redirección a HTTPS está escrita a mano.

### PR 1.34r Paquete del servidor para Windows armado en CI (~250 líneas, depende de: 1.9)
Meta: el servidor nunca compila; recibe un paquete armado y verificable por CI.
Specs: `control-plane-deployment` (instalación limpia); `product-security` (SDLC seguro, cadena de suministro); design §19.
- [ ] 1.34r.1 Workflow `server-package.yml` (push a `feat/**`, `main` y tags `v*`): `shieldd.exe` para `windows/amd64` con `CGO_ENABLED=0`, `-trimpath`, versión y commit por `-ldflags`; export estático de la consola cuando exista (1.34y); `deploy/windows/` y los runbooks
- [ ] 1.34r.2 `SHA256SUMS` del paquete y SBOM CycloneDX de `shieldd` (herramienta fijada por versión y checksum); artefacto del workflow con retención de 14 días
- [ ] 1.34r.3 En tags `v*`: GitHub Release con el paquete, los checksums y el SBOM; solo ese job tiene `contents: write`; el resto `contents: read`; acciones fijadas por SHA
- [ ] 1.34r.4 Test: un script verifica en CI que el zip contiene lo esperado y que los checksums coinciden; la firma del binario queda para el gate del certificado de firma de código
Tests: el propio workflow en CI.

### PR 1.34u `shieldd` en Windows: ACL de secretos y rutas por defecto (~300 líneas, depende de: 1.9b)
Meta: en Windows el chequeo de archivos secretos deja de ser un no-op (hoy `perms_windows.go` devuelve `nil`) y los defaults apuntan a `%ProgramData%\Shield` y a loopback.
Specs: `control-plane-deployment` "Secretos del host con ACL restrictivas" ("Archivo legible por Users", "Herencia activada"); `product-security` "Secretos del plano de control" ("Archivo secreto con permisos amplios"); design §19.3, §19.4; threat-model HOST-3.
- [ ] 1.34u.1 Test primero (`//go:build windows`, sin admin): evaluación pura de descriptores armados con `windows.SecurityDescriptorFromString` (SDDL en memoria): lectura para Users (`S-1-5-32-545`), Everyone (`S-1-1-0`) o Authenticated Users (`S-1-5-11`) falla y nombra el archivo; DACL sin `SE_DACL_PROTECTED` falla; dueño distinto de SYSTEM o Administrators falla; escritura para `NT SERVICE\shield-*` falla; SYSTEM + Administrators + lectura de `NT SERVICE\shield-*` pasa. Siempre por SID, nunca por nombre localizado
- [ ] 1.34u.2 Reemplazar el no-op de `server/internal/app/perms_windows.go` por `GetNamedSecurityInfo` (dueño y DACL) + la evaluación de 1.34u.1; en `dev` sigue siendo advertencia
- [ ] 1.34u.3 Crear `server/internal/app/defaults_windows.go` (y su par para otros SO): `SHIELD_SECRETS_DIR` y `SHIELD_NATS_CREDS_DIR` bajo `%ProgramData%\Shield\secrets`, `POSTGRES_HOST=127.0.0.1`, `SHIELD_LISTEN_ADDR=127.0.0.1:8080`; Linux sin cambios (test por SO)
- [ ] 1.34u.4 Job de CI `server-windows` en `ci.yml` (`windows-latest`): `cd server && go test ./...`, acciones fijadas por SHA
Tests: `go test ./internal/app/...` en `windows-latest`; ubuntu sigue verde.

### PR 1.34v Canal autenticado Caddy a API y Caddyfile de Windows (~360 líneas, depende de: 1.13, 1.34u)
Meta: la API solo atiende a Caddy por mTLS en loopback; ningún proceso local puede falsificar `X-Forwarded-For` ni `X-Client-Cert-Sha256`.
Specs: `product-security` "Canal autenticado entre el proxy y la API" ("Proceso local sin certificado", "Encabezado falsificado desde Internet", "Canal sin configurar"); `control-plane-deployment` "TLS en el proxy" ("HTTP plano"); design §19.5, ADR 20; threat-model HOST-6.
- [ ] 1.34v.1 Test primero (certs generados en el test con `crypto/x509`): sin certificado de cliente o con uno de otra CA no hay handshake; con el de Caddy responde y cree `X-Forwarded-For`; `X-Client-Cert-Sha256` fuera del canal mTLS se ignora; en producción en Windows, faltar `SHIELD_API_TLS_CERT_FILE`, `SHIELD_API_TLS_KEY_FILE` o `SHIELD_PROXY_CLIENT_CA_FILE` no arranca y nombra la variable
- [ ] 1.34v.2 Listener TLS de `shieldd api` con `RequireAndVerifyClientCert` cuando el canal está configurado; el par autenticado reemplaza a `SHIELD_TRUSTED_PROXIES` para creer los encabezados
- [ ] 1.34v.3 `shieldd pki proxy init`: CA local efímera (clave descartada), cert de servidor `shield-api.internal` y cert de cliente de Caddy, 2 años; públicos en `pki\`, claves en `secrets\`
- [ ] 1.34v.4 Contrato de `X-Client-Cert-Sha256` (hex en minúsculas del SHA-256 del DER del cert hoja): test con el formato de `{http.request.tls.client.fingerprint}` fijado
- [ ] 1.34v.5 Crear `deploy/windows/caddy/Caddyfile`: 80/443, `admin off`, `storage file_system`, log con rotación, `agents.<dom>` con mTLS de agentes, `/nats` al WebSocket local, `/v1/*` y `/api/v1/*` a la API por mTLS, redirección HTTP; `caddy validate` en CI con el binario fijado por SHA-256
Tests: unit en ubuntu y `windows-latest`; `caddy validate` en CI.

### PR 1.34w `shieldd` como servicio de Windows y Event Log (~340 líneas, depende de: 1.34u)
Meta: `api`, `ingest` y `worker` corren bajo el SCM, paran limpio, se reinician solos y registran en el Event Log.
Specs: `control-plane-deployment` "Servicios de Windows con cuenta propia y recuperación" ("Proceso terminado", "Variable obligatoria faltante"); `product-security` "Secretos del plano de control" ("Master key en variable de entorno", también dentro del archivo de configuración); design §19.3.
- [ ] 1.34w.1 Test primero: handler del servicio con un SCM falso (canales de `svc.ChangeRequest` y `svc.Status`): Stop y Shutdown cancelan el contexto y reportan StopPending y Stopped en <= 15 s; un error de configuración termina con código distinto de cero y nombra la variable; ningún registro contiene valores de secretos
- [ ] 1.34w.2 Crear `server/cmd/shieldd/service_windows.go` (`svc.IsWindowsService`, `svc.Run` con el rol) y `service_other.go`; fuera del SCM `run` no cambia
- [ ] 1.34w.3 Crear `server/internal/app/eventlog_windows.go`: handler de `slog` sobre `x/sys/windows/svc/eventlog`, fuentes `shield-api`, `shield-ingest`, `shield-worker`, IDs 1000/2000/3000; subcomando `shieldd eventlog install|remove`
- [ ] 1.34w.4 Crear `server/internal/app/envfile.go`: `--env-file` repetible (`CLAVE=valor`, sin interpolación, el archivo gana sobre el entorno); test primero de que un secreto por nombre dentro del archivo se rechaza en producción igual que en el entorno (1.9b)
- [ ] 1.34w.5 Test de integración (tag `integration`, `windows-latest`, admin): registrar un servicio de prueba con cuenta virtual y recuperación, arrancarlo, matar el proceso, ver el reinicio y el evento en el Event Log, desinstalarlo
Tests: unit e integración con tag en `windows-latest`.

### PR 1.34x Instalador 1/2: binarios fijados, ACLs, PostgreSQL y servicios (~400 líneas, depende de: 1.34v, 1.34w, 1.15b)
Meta: `Install-Shield.ps1` idempotente, con modo validación, deja PostgreSQL y los cinco servicios del producto creados con cuenta virtual, privilegios mínimos, recuperación y ACLs; Pester en CI.
Specs: `control-plane-deployment` "Instalación nativa en Windows Server" ("Reejecución", "Binario alterado", "Modo validación", "Puerto ocupado"), "Servicios de Windows con cuenta propia y recuperación", "PostgreSQL y NATS no alcanzables desde la red", "Secretos del host con ACL restrictivas" ("Cuenta de servicio ajena"); design §19.2, §19.4, §19.7.
- [ ] 1.34x.1 Test primero (Pester 5 con mocks): SHA-256 distinto aborta antes de cualquier cambio y nombra el archivo; la segunda corrida no crea nada; `-ValidateOnly` no llama a ningún cmdlet que cambie el sistema; 443 ocupado aborta nombrando el proceso; las ACL se arman por SID (`*S-1-5-32-544`), nunca por nombre
- [ ] 1.34x.2 Crear `deploy/windows/versions.json` (instalador oficial de PostgreSQL 17, `nats-server`, Caddy, `age`, Pester: versión, URL, SHA-256) y `Get-ShieldBinary` (descarga o `-BinaryCache`; verifica antes de usar)
- [ ] 1.34x.3 Crear `deploy/windows/Shield.Install.psm1` e `Install-Shield.ps1` (Windows PowerShell 5.1, `SupportsShouldProcess`, `-ValidateOnly`): prerrequisitos, carpetas y ACL de design §19.4 con herencia deshabilitada, `deploy/windows/secrets-acl.json`
- [ ] 1.34x.4 PostgreSQL desatendido con `--optionfile`; servicio `shield-postgres` con cuenta virtual; `listen_addresses` y `pg_hba` solo loopback con `scram-sha-256`; locale independiente del SO; si el modo desatendido no lo permite, plan B de design §19.10 (zip + `pg_ctl register`) y se registra el hallazgo [NV]
- [ ] 1.34x.5 Servicios `shield-nats`, `shield-caddy`, `shield-api`, `shield-ingest`, `shield-worker`: cuenta virtual, SID `unrestricted`, `sc.exe privs` mínimos, recuperación 5/30/60 s con `failureflag 1`, dependencias, archivos `.env` por servicio, `shieldd eventlog install`. NATS y Caddy con su soporte nativo del SCM [NV]; WinSW (MIT) solo si falla, registrando el hallazgo
- [ ] 1.34x.6 Crear `deploy/windows/nats/nats.conf` (loopback, rutas bajo `C:\ProgramData\Shield\data\nats`, log con rotación) y `.github/workflows/windows-deploy.yml`: PSScriptAnalyzer, Pester (nupkg fijado por SHA-256) y `-ValidateOnly` con una config de ejemplo (`example.com`)
Tests: Pester y `-ValidateOnly` en `windows-latest`.

### PR 1.34y Consola como export estático y CSP por hashes en build (~390 líneas, depende de: 1.37, 1.34v)
Meta: la consola sale como archivos estáticos que sirve Caddy, sin Node.js en el servidor, con CSP por página sin `unsafe-inline` ni `unsafe-eval`.
Specs: `product-security` "Consola con CSP estricta sin runtime de servidor" ("Script inyectado", "Manejador inline en el build"); `control-plane-deployment` "Consola sin runtime en el servidor"; design §19.6, ADR 19; threat-model WEB-2.
- [x] 1.34y.1 Test primero (Vitest, HTML de muestra): cada script y estilo inline sale con su SHA-256; los `<script src="/_next/static/...">` pasan a un cargador inline con hash; un `onclick`, una URL `javascript:` o un script de otro origen hacen fallar el build nombrando la página; `csp.caddy` tiene un matcher por página y la política por defecto (hecho; fixtures en `web/scripts/csp-from-export.test.mjs`)
- [x] 1.34y.2 `web/next.config.ts`: `output: 'export'`, `trailingSlash: true`, `rewrites` solo en `next dev`; borrar `web/src/proxy.ts` y `dynamic = 'force-dynamic'`; actualizar `next-config.test.ts` y `security-headers.test.ts` (`buildCsp(hashes)`) (hecho; `proxy.ts`, `security-headers.ts` y su test borrados: los encabezados fijos pasaron a `deploy/caddy/console.caddy`, con test)
- [x] 1.34y.3 Crear `web/scripts/csp-from-export.mjs` (parser HTML fijado, sin regex) como `postbuild`; salida `out/_shield/csp.caddy` y `out/_shield/csp.json` (hecho; parse5 8.1.1 fijado. El build real solo corre en CI: paso nuevo en el job `js` de `ci.yml`)
- [x] 1.34y.4 Servir `out/` con `file_server` e importar `csp.caddy` en `deploy/windows/caddy/Caddyfile` y en `deploy/caddy/Caddyfile`; encabezados fijos en el snippet de Caddy con los valores de hoy; caché `immutable` para `/_next/static/*` (hecho para `deploy/caddy/Caddyfile` y el snippet compartido `deploy/caddy/console.caddy`. PENDIENTE en 1.34v: `deploy/windows/caddy/Caddyfile` debe hacer `import` de `console.caddy` y de `out/_shield/csp.caddy` con `SHIELD_CONSOLE_ROOT` apuntando al export)
- [x] 1.34y.5 Alternativa Linux: compose deja el contenedor `web` y una imagen de Caddy lleva el export (`deploy/docker/caddy.Dockerfile`); el humo de `deploy.yml` sigue verde (hecho; `web.Dockerfile` pasó a `caddy.Dockerfile` y el servicio `web` salió de compose. `docker compose config` verificado; la imagen se construye solo en CI/humo)
Tests: `pnpm --filter web test`; build en CI; humo de compose.
Nota: desde este slice las vistas con ID van por query string (design §19.6, punto 4). Si el cargador rompe la hidratación en el E2E de 1.40, plan B de §19.6 (`'self'` + hashes) sin volver a Node.

### PR 1.34z Instalador 2/2: bootstrap, chequeo, upgrade y desinstalación (~390 líneas, depende de: 1.34x, 1.34y, 1.13b)
Meta: del servidor limpio a un servidor sano con un comando; upgrade con vuelta atrás y desinstalación que no pierde datos.
Specs: `control-plane-deployment` "Instalación nativa en Windows Server" ("Instalación limpia"), "Servicios de Windows con cuenta propia y recuperación" ("Proceso terminado", "Reinicio del servidor", "Servicio caído"), "TLS en el proxy" ("Superficie expuesta"), "PostgreSQL y NATS no alcanzables desde la red" ("Conexión desde la red"), "Secretos del host con ACL restrictivas" ("Deriva detectada"), "Upgrade y desinstalación", "Consola sin runtime en el servidor"; design §19.7, §19.9.
- [ ] 1.34z.1 Test primero (Pester con mocks): el bootstrap corre `migrate`, `pki init --root-export`, `pki proxy init` y el alta del primer tenant y owner una sola vez; el upgrade llama al backup antes de `migrate` y, si `migrate` falla, vuelve a `bin\previous\`; la desinstalación sin `-RemoveData` no toca `data`, `secrets` ni `backup`
- [ ] 1.34z.2 Bootstrap: generar secretos (master key, contraseñas) directo en `secrets\` con su ACL, nunca por pantalla ni por línea de comandos; copiar el export de la web; arrancar servicios en orden
- [ ] 1.34z.3 Crear `deploy/windows/Test-ShieldDeployment.ps1` (servicios, cuentas, privilegios, puertos solo en loopback con una prueba por la IP no loopback, hashes de binarios) y sumar a `shieldd doctor` los chequeos de Windows (ACL de todos los secretos contra `secrets-acl.json`, vencimiento del canal del proxy)
- [ ] 1.34z.4 `Update-Shield` y `Uninstall-Shield` (design §19.7)
- [ ] 1.34z.5 Humo completo en `windows-deploy.yml` (manual y nocturno): instalar con certificados locales de Caddy, chequeo sano, kill de `shield-api` y reinicio en <= 60 s, HTTP a HTTPS, 5432 y 4222 inalcanzables por la IP no loopback, sin `node.exe`, upgrade a la misma versión, desinstalación. Registrar en el PR los [NV] de design §19.10 resueltos
- [ ] 1.34z.6 Actualizar `docs/runbooks/deploy.md` (1.15b.7) para usar el instalador
Tests: Pester en cada PR; humo completo manual o nocturno.

### PR 1.34b Restricción de red y endurecimiento del host Windows (~360 líneas, depende de: 1.34z)
Meta: equivalentes de Windows a las redes internas de compose: firewall de entrada y de salida por servicio, consola restringible por CIDR, RDP y WinRM acotados, Defender sin exclusiones y auditoría. Los backups pasan a 1.34c.
Specs: `product-security` "Superficie de administración restringible" ("Consola desde fuera de la lista", "Enrolamiento con la restricción activa"); `control-plane-deployment` "Endurecimiento del host" ("Regla de entrada extra", "Exclusión de Defender", "Salida bloqueada", "Cambio auditado"), "PostgreSQL y NATS no alcanzables desde la red" ("Configuración ampliada por error"); design §18.4, §19.7; threat-model HOST-4, HOST-8.
- [ ] 1.34b.1 Test primero (Pester con mocks): solo hay reglas de entrada para TCP 80 y 443 hacia `shield-caddy`; bloqueo explícito de 5432, 4222, 8222, 8443 y 8080 a 8082; salida bloqueada salvo loopback para api, ingest, nats y postgres; RDP y WinRM se restringen por `Name` de regla (no `DisplayName`) solo si hay `-AdminCidrs` y nunca se habilitan; ninguna exclusión de Defender; `auditpol` por GUID
- [ ] 1.34b.2 Implementar en `Shield.Install.psm1` el firewall, la auditoría (alta de servicios, cambios de firewall y de la política, SACL en `secrets`) y la política de Windows Update documentada
- [ ] 1.34b.3 Consola restringible: matcher `remote_ip` con `SHIELD_ADMIN_ALLOWED_CIDRS` en ambos Caddyfiles, sin cortar `/api/v1/agent/enroll`, `/api/v1/mobile/*` ni `agents.<dom>`; pruebas en el humo de compose (subred conocida) y en el de Windows
- [ ] 1.34b.4 `Test-ShieldDeployment.ps1`: reglas de entrada extra (por ejemplo 3389 desde cualquier IP), Defender activo y sin exclusiones sobre rutas o binarios del producto, `listen_addresses` de PostgreSQL, BitLocker en el volumen de datos (advertencia), auditoría aplicada, último parche de más de 35 días (advertencia)
- [ ] 1.34b.5 Documentar en `deploy/windows/README.md` las reglas, las exclusiones de la consola y por qué
Tests: Pester en CI; el humo completo verifica que `shield-api` no sale a Internet.

### PR 1.34c Backups en Windows: tarea programada, `pg_dump` y `age` (~330 líneas, depende de: 1.34z, 1.13b)
Meta: backup diario cifrado de base y de secretos, con retención, sin texto plano en disco, y restore probado.
Specs: `control-plane-deployment` "Persistencia y backup" ("Backup diario", "Retención", "Falla del backup", "Restore"); `product-security` "Secretos del plano de control" (backup cifrado fuera del servidor); design §19.8; threat-model HOST-9.
- [ ] 1.34c.1 Test primero (Pester): si `pg_dump` sale con error no queda `.age` parcial aunque `age` termine bien; la retención borra solo `.age` de más de 14 días; el resultado va al Event Log y a `last-success.json`
- [ ] 1.34c.2 Migración `*_backup_role.sql`: rol `shield_backup` con `LOGIN BYPASSRLS` y `pg_read_all_data`; test de integración: `pg_dump` con ese rol vuelca filas de dos tenants con RLS forzada
- [ ] 1.34c.3 Crear `deploy/windows/backup/Backup-Shield.ps1`: tuberías binarias `pg_dump -Fc | age -R` y `tar.exe` de `secrets`, `config` y `pki` hacia `age -R`, con `System.Diagnostics.Process` y chequeo de ambos códigos de salida; copia offsite opcional
- [ ] 1.34c.4 Registrar la tarea `Shield-Backup` desde el instalador (SYSTEM, diaria, `StartWhenAvailable`); `shieldd doctor` marca no sano si el último backup correcto tiene más de 26 h
- [ ] 1.34c.5 Humo completo: backup con una clave `age` generada en el job, restore en una base vacía (tenants, hosts e incidentes vuelven) y descifrado imposible sin la clave privada
Tests: Pester en CI; integración de la migración en ubuntu; humo completo.
Nota: la alternativa Linux no recibe backup automatizado en el MVP; su apéndice documenta `pg_dump` manual con el mismo rol.

### PR 1.35 Documentación E1 en español (~330 líneas, depende de: 1.33, 1.34z, 1.34b, 1.34c)
Meta: instalación en Windows Server, upgrade, desinstalación, piloto, rollback, backup y restore.
Specs: `control-plane-deployment` "Salud y guía en español" ("Guía completa"), "Persistencia y backup" ("Restore"), "Upgrade y desinstalación".
- [ ] 1.35.1 Crear `docs/install.md`: Windows Server 2022/2025 limpio a servidor sano con el instalador (verificar el SHA-256 del paquete antes de `Unblock-File` mientras no esté firmado); requisitos de red del cliente; apéndice corto con la alternativa Linux
- [ ] 1.35.2 Crear `docs/runbooks/pilot.md` (sombra 2 a 4 semanas, calibración, métrica de FP)
- [ ] 1.35.3 Crear `docs/runbooks/rollback.md` (upgrade fallido, binarios previos) y `docs/runbooks/restore.md` (clave privada `age` traída en un medio externo y retirada al terminar)
- [ ] 1.35.4 Ensayo cronometrado de instalación en un Windows Server limpio (< 30 min) y restore con tenants, hosts e incidentes
Tests: ensayo registrado en el PR.

### PR 1.35b Runbook de compromiso de plataforma, documento (~180 líneas, depende de: 1.34b, 1.13b)
Meta: procedimiento escrito y revisado. El código de rotación y el simulacro entran en E2 (2.9b, 2.9c), junto con la capacidad que protegen.
Specs: `product-security` "Divulgación y respuesta a compromiso de plataforma" ("Reporte externo"); design §18.9, §19; threat-model HOST-1 a HOST-10.
- [ ] 1.35b.1 Crear `docs/runbooks/platform-compromise.md` con los 6 pasos de §18.9 (contener, clave de tenant, CA emisora, raíz comprometida, hosts aislados, reconstruir y rotar secretos); los pasos que dependen de código de E2 quedan marcados "disponible desde 2.7, 2.9b o 2.9c"
- [ ] 1.35b.2 Pasos propios del host Windows: preservar el registro de Seguridad y el Event Log antes de tocar nada, reconstruir el servidor desde cero (no limpiarlo), rotar todos los secretos y el canal del proxy (`pki proxy init`), y antes de volver a producción revisar cuentas locales, reglas de firewall, exclusiones de Defender y hashes de binarios
- [ ] 1.35b.3 Revisar `SECURITY.md` (contacto, plazos, alcance) y enlazar el runbook desde `README.md` y `docs/runbooks/secrets.md`
Tests: revisión del documento en el PR (enlaces válidos).

### PR 1.36 Simulador `ransim` y laboratorio (~390 líneas, depende de: 1.31)
Meta: reproducir ransomware seguro en la VM Hyper-V.
Specs: `endpoint-detection` "Simulador de cifrado toca un canario", "Medición en laboratorio"; `risk-scoring` "Critical en sombra"; `product-security` "Simulador ransim solo para laboratorio" ("Sin marcador de laboratorio", "Ruta fuera del laboratorio", "Reversión").
- [ ] 1.36.1 Crear `tools/ransim/main.go` con TODO el código bajo `//go:build ransimlab`: exige `C:\ransim-lab.marker` y `RANSIM_LAB=1`, solo opera dentro de `C:\ransim\`
- [ ] 1.36.2 Cifrado AES-CTR con clave conocida, `ransim restore`, renombre `.ransim`, notas por carpeta, toca canarios de prueba, perfiles lento y rápido
- [ ] 1.36.3 Crear `lab/Invoke-LabScenario.ps1` con escenario `ransim-basic` y medición de latencia, CPU y RAM (`typeperf`)
- [ ] 1.36.4 Test unit: sin marcador termina sin tocar archivos; con marcador y ruta `C:\Users` se niega; rechaza rutas fuera de `C:\ransim\`; `ransim restore` devuelve el contenido original
- [ ] 1.36.5 `--sabotage` solo en VM con checkpoint (documentado)
Tests: `go test ./tools/...`; corrida de 50 en laboratorio para el p95.

### PR 1.36b `ransim` aislado del producto (~220 líneas, depende de: 1.36, 1.33b)
Meta: el simulador no puede terminar dentro del agente, del instalador ni del release.
Specs: `product-security` "Simulador ransim solo para laboratorio" ("Fuga al producto"); design §18.8; threat-model SC-6.
- [ ] 1.36b.1 Test primero: un fixture en el que `agent` importa `tools/ransim` hace fallar el test de arquitectura
- [ ] 1.36b.2 Crear `agent/internal/arch/ransim_test.go` y su par en `server`: `go list -deps -tags ransimlab ./...` no incluye `tools/ransim`
- [ ] 1.36b.3 Job de CI `ransim-isolation`: `go build ./...` normal no produce binario de `ransim`; `go build ./tools/ransim` sin tag falla por constraints; los workflows no contienen `ransimlab`
- [ ] 1.36b.4 Confirmar que el chequeo de contenido del MSI de 1.33b falla si aparece `ransim`
Tests: los de arriba, en ubuntu.

## 7. Pista E: web mínima

### PR 1.37 Web base: auth, layout, cliente de API (~390 líneas, depende de: 1.2, 1.12b)
Meta: Next.js (App Router, TS) en español con login.
Specs: `web-console` "Idioma"; `tenant-management` "Autenticación de usuarios".
- [x] 1.37.1 Crear `web/` con Next.js, cliente tipado desde `contracts/gen/ts`, mismo origen (`/api/*`)
- [x] 1.37.2 Pantalla de login con TOTP, enrolamiento obligatorio de TOTP en el primer login (todos los roles), `layout` y navegación en español, manejo de sesión vencida y de cuenta bloqueada
- [x] 1.37.3 Config de Vitest + Testing Library, ESLint y typecheck
- [x] 1.37.4 Mock del OpenAPI para tests (fake de `fetch` tipado desde el contrato, sin MSW)
- [x] 1.37.5 Test: textos en español en la pantalla de login y el layout
- [ ] 1.37.6 Agregar `GET /api/v1/auth/session` (rol, token CSRF, estado de TOTP) en el servidor y en el contrato; hoy la web guarda el token CSRF y el rol en `sessionStorage` y recargar la página pide login de nuevo
Tests: `pnpm --filter web test`; CI ubuntu.
Notas:
- Cuenta bloqueada, deshabilitada o con credenciales malas devuelven el mismo 401 a propósito (no revela cuentas); la web no puede distinguirlas y el mensaje menciona el bloqueo.
- CSP con nonce por request y `strict-dynamic` en `src/proxy.ts`, sin `unsafe-eval` en producción; verificada solo con tests unitarios hasta que haya un render real (1.40). La reemplaza la CSP por hashes en build del export estático (1.34y, design §19.6).
- `eslint` queda en 9.39.5 (fin de vida) porque `eslint-config-next` 16.5.1 no acepta 10; es solo de desarrollo, revisar cuando `eslint-config-next` lo soporte.
- Los endpoints que mutan y ya están en el contrato (allowlist, hosts protegidos, políticas, tokens de enrolamiento) todavía no declaran el header CSRF: declararlo al implementarlos (1.15, 1.19, 1.20).

### PR 1.38 Web: hosts (~380 líneas, depende de: 1.19, 1.20b, 1.37)
Meta: lista, detalle, `protegido`, estado de conexión.
Specs: `web-console` "Vista de hosts" ("Host sin contacto"), "Gestión de protegido" ("Rol sin permiso"), "Conexión en vivo perdida".
- [ ] 1.38.1 Test primero: host "sin contacto" muestra la hora del último heartbeat; viewer no ve el control `protegido`; owner marca `protegido` con TOTP y ve el cambio aplicado
- [ ] 1.38.2 Lista de hosts (score, nivel, conexión, heartbeat, modo, etiqueta)
- [ ] 1.38.3 Detalle de host con control de `protegido` solo para `owner` (TOTP, 1.20b; en E2 pasa a solicitud, 2.17c)
- [ ] 1.38.4 Polling cada 5 s y banner "datos desactualizados" con reintento
Tests: Vitest con mock del contrato.
Nota: export estático (1.34y): el detalle va en `/hosts/detalle/?id=<id>` con `useSearchParams` dentro de `Suspense`, no en `/hosts/[id]` (design §19.6).

### PR 1.39 Web: incidentes y allowlist (~380 líneas, depende de: 1.38, 1.20b)
Meta: lista y detalle con línea de tiempo, clasificación, allowlist, tokens.
Specs: `web-console` "Vista de incidentes" ("Detalle en sombra"); `incident-management` "Marcar falso positivo".
- [ ] 1.39.1 Test primero: detalle en sombra muestra señales, score y "habría aislado"
- [ ] 1.39.2 Lista y detalle de incidentes con línea de tiempo
- [ ] 1.39.3 Acción resolver o falso positivo con nota y oferta de allowlist
- [ ] 1.39.4 Pantallas de allowlist (alta inmediata con TOTP y auditoría en E1) y de tokens de enrolamiento (con lote CSV)
- [ ] 1.39.5 Pantalla de política (ver versión y avance de aplicación)
Tests: Vitest.
Nota: mismo criterio que 1.38 para el detalle de incidente (`/incidentes/detalle/?id=<id>`).

### PR 1.39b Web: alertas de guardrail y usuarios (~220 líneas, depende de: 1.39, 1.18b, 1.12b)
Meta: ver los rechazos del agente y administrar bloqueos de cuentas.
Specs: `tenant-management` "Fuerza bruta sobre una cuenta" (desbloqueo); `product-security` "Guardrails del agente" (alerta visible).
- [ ] 1.39b.1 Test primero: un `policy_rejected_guardrail` muestra un banner de prioridad alta con la regla violada; un owner desbloquea una cuenta bloqueada y resetea su TOTP
- [ ] 1.39b.2 Banner de alertas de guardrail (1.18b) por tenant
- [ ] 1.39b.3 Pantalla de usuarios: desbloquear cuenta y reset de TOTP (owner)
Tests: Vitest con mock del contrato.

### PR 1.40 E2E web y latencia de visualización (~300 líneas, depende de: 1.39b, 1.34, 1.34y)
Meta: Playwright contra compose dev (en CI; sirve el mismo export estático que Windows); cierre de E1.
Specs: `web-console` "Latencia de visualización" ("Evento nuevo"); `tenant-management` "Test RLS automatizado" (nivel UI); `product-security` "Consola con CSP estricta sin runtime de servidor" ("Sin violaciones en uso normal").
- [ ] 1.40.1 Configurar Playwright contra `docker compose` dev, con Chromium, Firefox y WebKit
- [ ] 1.40.7 Test: login y vistas de E1 sin ningún `securitypolicyviolation` en los tres motores; un `<script>` inyectado en una página de prueba no se ejecuta. Si falla la hidratación con el cargador, aplicar el plan B de design §19.6 y registrarlo
- [ ] 1.40.2 Test: evento publicado por NATS aparece en la lista en <= 10 s sin recargar
- [ ] 1.40.3 Test: usuario del tenant A no ve host ni incidente del tenant B
- [ ] 1.40.4 Test: servidor cae y la consola muestra "datos desactualizados" y se recupera
- [ ] 1.40.5 Test: un owner agrega una entrada de allowlist con TOTP y la política nueva queda publicada y auditada; sin TOTP vigente no cambia nada; 5 TOTP fallidos bloquean la cuenta
- [ ] 1.40.6 Job de CI e2e (manual o en `main`)
Tests: los de arriba.

Hito: con 1.40 cerrado, Entrega 1 se pilotea en sombra (ver `docs/runbooks/pilot.md`).

---

# PARTE 2: ENTREGA 2 (responder)

Todo detrás de flags apagados: `tenants.mode=shadow`, `auto_response_enabled=false`, `FEED_ENABLED=false`, `LLM_ENABLED=false`. El pasaje a enforce es por tenant después de 2 a 4 semanas de sombra.

## 8. Agente: respuesta

### PR 2.1 WFP etapa 1: corte de SMB saliente (~380 líneas, depende de: 1.31)
Meta: `Isolator.CutSMB` con proveedor, sublayer y F1 persistentes.
Specs: `host-isolation` "Contención parcial" ("Corte inmediato").
- [ ] 2.1.1 Test primero (integración Windows, sesión DINÁMICA y GUID de test): F1 bloquea 445/139 y deja el resto de la red
- [ ] 2.1.2 Crear `adapters/windows/wfp/provider.go` con `github.com/tailscale/wf` fijado (proveedor y sublayer con GUID fijo, persistente)
- [ ] 2.1.3 Crear `wfp/stage1.go` con F1 (ALE_AUTH_CONNECT v4/v6, TCP 445/139, peso 10)
- [ ] 2.1.4 Reset de sesiones TCP 445/139 IPv4 con `SetTcpEntry` [NV]
- [ ] 2.1.5 Estado local `none -> smb_cut` en bbolt
Tests: `go test -tags=integration ./internal/adapters/windows/wfp/...`.

### PR 2.1b Guardrail de red: `mgmt_ips` y `server_ips` (~150 líneas, depende de: 2.1, 1.4b)
Meta: un servidor comprometido no puede abrir un hueco en el aislamiento. Solo importa cuando existe el aislamiento.
Specs: `product-security` "Guardrails del agente" ("Hueco en el aislamiento"); decisión del CISO (agente rechaza `mgmt_ips` más ancha que /24).
- [ ] 2.1b.1 Test primero: sobres bien firmados con `mgmt_ips` o `server_ips` en `0.0.0.0/0`, más amplios que /24 (IPv4) o /64 (IPv6), o con más de 16 entradas se rechazan enteros; /24 y 16 entradas se aceptan
- [ ] 2.1b.2 Agregar la regla a `policyguard` (`limits.go`, `validate.go`) y al corpus de 1.5b
- [ ] 2.1b.3 Extender `FuzzValidate` para la regla
Tests: `cd contracts/policyguard && go test ./...`.

### PR 2.2 WFP etapa 2: aislamiento total (~390 líneas, depende de: 2.1, 2.1b)
Meta: F2 a F6 con permit al servidor.
Specs: `host-isolation` "Aislamiento persistente con canal de consola"; `agent-enrollment` base.
- [ ] 2.2.1 Test primero (integración): tras aislar, solo `server_ips:443` desde el app-id del agente, loopback y DHCP pasan
- [ ] 2.2.2 Crear `wfp/stage2.go` con F2 block-all (peso 1) y permits F3 a F6 (peso 15)
- [ ] 2.2.3 Refresco de `server_ips` en cada heartbeat (unión de lo informado y DNS propio) guardado en bbolt
- [ ] 2.2.4 Etapas independientes: si la 2 falla, la 1 queda
- [ ] 2.2.5 Resolver [NV] "permit duro", reautorización de flujos existentes
Tests: integración con tag.

### PR 2.3 Persistencia y reconciliación (~320 líneas, depende de: 2.2)
Meta: el aislamiento sobrevive a kill y reinicio; falla cerrada.
Specs: `host-isolation` "Kill del agente", "Reinicio del host".
- [ ] 2.3.1 Test primero: estado aislado + faltan filtros los reaplica y emite `agent_tamper`; filtros sin estado quedan y reportan "aislado huérfano"
- [ ] 2.3.2 Crear `wfp/reconcile.go` y llamarlo al iniciar
- [ ] 2.3.3 Filtros con flag persistente + copia boot-time [NV semántica]
- [ ] 2.3.4 Test de laboratorio: reinicio de la VM con checkpoint y kill del agente, el canal sigue abierto
Tests: integración y laboratorio.

### PR 2.4 Ejecutor: matar árbol y wiring de acciones (~350 líneas, depende de: 1.4, 2.2)
Meta: `Decide` a acciones reales, solo con `enforce` y `auto_enabled`.
Specs: `host-isolation` "Auto-aislamiento apagado por defecto" (ambos escenarios), "Contención parcial", "Tiempo de aislamiento".
- [ ] 2.4.1 Test primero (fake): protegido hace kill + SMB y espera aprobación; no protegido hace kill + SMB + aislamiento total; sombra no hace nada
- [ ] 2.4.2 Crear `adapters/windows/proc/kill.go` (`KillTree`; nunca System, smss, csrss, wininit, services, lsass, winlogon; sin atribución no mata)
- [ ] 2.4.3 Crear `agent/internal/app/executor.go` que corre las acciones y publica `evt.<agent>.response`
- [ ] 2.4.4 Medir latencia hasta aislamiento en laboratorio (meta p95 <= 5 s, también sin servidor)
Tests: unit del ejecutor con fakes; integración del kill.

### PR 2.5 Comandos firmados en el agente (~360 líneas, depende de: 1.30, 2.3, 1.8b)
Meta: `rpc.cmd.pending`, verificación y `release`.
Specs: `host-isolation` "Liberación firmada y break-glass" ("Orden repetida"); `product-security` "Sin actualización remota del agente" ("Comando de actualización").
- [ ] 2.5.1 Test primero: orden inválida, vencida (10 min), repetida, de otro host o de otro tenant se rechaza y audita; un tipo de comando desconocido (por ejemplo `update`) se rechaza y audita
- [ ] 2.5.2 Crear `agent/internal/app/commands.go` (verifica con 1.5, aplica `isolate` o `release`)
- [ ] 2.5.3 `Isolator.Release` borra todos los filtros del proveedor propio y vuelve a `none`
- [ ] 2.5.4 Evento `evt.<agent>.audit` por cada comando rechazado
- [ ] 2.5.5 Reaccionar a `cmd.<agent>` (nudge) y a `pending_cmds` del heartbeat
Tests: unit; integración con NATS.

### PR 2.5b Evidencia local para `isolate` (C1) (~320 líneas, depende de: 2.5, 1.8b)
Meta: un servidor comprometido no puede aislar hosts sanos; un analista sí puede actuar sobre un host con cualquier evidencia local.
Specs: `host-isolation` "Aislamiento solo con evidencia local" (los 3 escenarios); `product-security` "Guardrails del agente" ("Orden `isolate` sin evidencia local"); threat-model Top 2, decisión C1.
- [ ] 2.5b.1 Test primero (fake con `Clock`): sin score local >= 40 en 24 h, un `isolate` firmado y válido se rechaza (`isolate_without_local_evidence`) con 0 llamadas al Isolator; con 45 hace 3 h se ejecuta; con evidencia de hace 25 h se rechaza; la contención parcial ordenada por el servidor sigue la misma regla; el auto-aislamiento por score local propio no cambia
- [ ] 2.5b.2 Crear `agent/internal/domain/evidence.go`: máximo de score con hora; constantes embebidas `MinEvidenceScore=40` (Medium) y `EvidenceWindow=24h`, no configurables por política (test que lo confirma)
- [ ] 2.5b.3 Persistir el máximo en bbolt (bucket `evidence`, sobrevive reinicio, rotación por ventana)
- [ ] 2.5b.4 En `commands.go` (2.5), consultar la evidencia antes de `isolate`, auditar en 1.8b y reportar `evt.<agent>.audit`
- [ ] 2.5b.5 Heartbeat del agente informa `local_max_score_24h` (OpenAPI y regeneración); el servidor rechaza de entrada un pedido de aislamiento manual sin evidencia, con el mensaje "sin evidencia local: usar el firewall del cliente"
- [ ] 2.5b.6 Anotar en el PR la decisión C1 y su revisión junto con C2
Tests: unit del dominio y de `commands.go` con fakes; integración del heartbeat.

### PR 2.6 Servidor: tablas de E2 y auditoría de incidentes (~260 líneas, depende de: 1.18, 1.13, 1.11b)
Meta: tablas de comandos, aprobaciones y demás con RLS; retrofit de auditoría en incidentes. `audit_log` ya existe desde 1.11b.
Specs: `incident-management` "Auditoría inmutable" (cobertura de los cambios de estado).
- [ ] 2.6.1 Test primero (integración): cada cambio de estado de un incidente genera una entrada en `audit_log`; el test RLS de 1.11 sigue verde con las tablas nuevas
- [ ] 2.6.2 Migración `*_e2_schema.sql`: `commands`, `approvals`, `approval_challenges`, `killswitches`, `mobile_devices`, `reports`, `intel_bundles` con RLS donde corresponda
- [ ] 2.6.3 Auditar los cambios de estado de incidentes (retrofit de 1.18). La etiqueta `protegido` y la allowlist ya se auditan desde 1.20b
Tests: integración; los tests de 1.18 y 1.19 siguen verdes.

### PR 2.6b Copia externa de la auditoría (C5) (~380 líneas, depende de: 1.11b, 1.9b, 1.17)
Meta: copia append-only de `audit_log` en un bucket S3-compatible con Object Lock, apagada por defecto en el piloto.
Specs: `product-security` "Copia externa de la auditoría" ("Bucket inalcanzable", "Apagada en el piloto"); threat-model CP-4, decisión C5.
- [ ] 2.6b.1 Test primero (MinIO con Object Lock en testcontainers): con `AUDIT_OFFSITE_ENABLED=true` cada lote de `audit_log` aparece como objeto inmutable con `prev_hash`; borrar o sobrescribir el objeto falla por retención; apagada no envía nada; con el bucket caído la acción auditada igual se completa y el envío se reintenta
- [ ] 2.6b.2 Crear `server/internal/adapters/auditsink/s3.go` (cliente S3-compatible [NV librería y licencia], retención Object Lock en modo compliance, claves `tenant/aaaa/mm/dd/<seq_desde>-<seq_hasta>.json`)
- [ ] 2.6b.3 Job `jobs.auditship` del worker: envía las entradas con `seq` mayor que `shipped_through_seq` (tabla `audit_shipping_state`) después del commit, con backoff
- [ ] 2.6b.4 Config `AUDIT_OFFSITE_ENABLED` (false por defecto), `AUDIT_S3_ENDPOINT`, `AUDIT_S3_BUCKET`, `AUDIT_S3_ACCESS_KEY_FILE`, `AUDIT_S3_SECRET_KEY_FILE` (1.9b); agregarlas a `deploy/.env.example` y a los secrets de compose, y a `deploy/windows/secrets-acl.json` y al `.env` de `shield-worker` (lectura solo para `NT SERVICE\shield-worker`)
- [ ] 2.6b.5 Anotar en `docs/runbooks/secrets.md` el gate "habilitada antes de vender"
Tests: integración con MinIO.

### PR 2.6c Verificación y atraso de la copia externa (~250 líneas, depende de: 2.6b)
Meta: detectar una auditoría reescrita y mostrar cuando la copia se atrasa.
Specs: `product-security` "Copia externa de la auditoría" ("Servidor comprometido borra la auditoría", "Bucket inalcanzable").
- [ ] 2.6c.1 Test primero: `shieldd audit verify --offsite` detecta una fila reescrita en Postgres comparando contra la copia; un atraso mayor a 15 min marca "copia externa atrasada"
- [ ] 2.6c.2 Comando `shieldd audit verify [--offsite]`
- [ ] 2.6c.3 `GET /audit/status` con `offsite_enabled`, `shipped_through_seq` y atraso
- [ ] 2.6c.4 Agregar la verificación contra la copia externa al paso 6 de `docs/runbooks/platform-compromise.md`
Tests: integración con MinIO.

### PR 2.6d `policyguard.Classify`, `DiffHash` y reducciones en el agente (~380 líneas, depende de: 1.4b, 1.5b, 1.8b)
Meta: función pura que dice qué cambios reducen protección (misma en servidor y agente) y el agente que audita las reducciones que acepta. Entra con la capacidad de respuesta que protege.
Specs: `product-security` "Cuatro ojos" (qué reduce protección); "Guardrails del agente" ("Reducción aceptada"); design §18.1.
- [ ] 2.6d.1 Test primero: tabla de §18.1. Reducen: alta o ampliación de allowlist; subir High o Critical; bajar severidad, confianza o tope; acortar `H` o `W`; quitar ubicaciones de canarios; `mode` de enforce a shadow; `auto_enabled` a false; marcar un host `protegido`; agregar `mgmt_ips`. Lo contrario no reduce. Un cambio mixto lista solo las reducciones
- [ ] 2.6d.2 Crear `contracts/policyguard/classify.go`: `Classify(old, new Policy) []Reduction` con `Reduction{Kind, Detail}`
- [ ] 2.6d.3 Crear `diff.go`: `Diff(old, new)` legible y `DiffHash(old, new)` determinístico (ata la aprobación de 2.6f)
- [ ] 2.6d.4 `FuzzClassify`: sin pánico, `Classify(p, p)` vacío, `DiffHash` estable
- [ ] 2.6d.5 `ApplyPolicy` (1.5b) devuelve `Reductions`; el agente audita `policy_reduction_applied` con versión, diff y `requested_by`/`approved_by`, y lo reporta (encolado sin red); suma el kind al OpenAPI
- [ ] 2.6d.6 Test: una política con una entrada de allowlist por SHA-256 aprobada por cuatro ojos se acepta y deja la reducción en la auditoría local
Tests: `cd contracts/policyguard && go test ./...`; `go test ./internal/domain/...` del agente.

### PR 2.6e Cuatro ojos 1/3: solicitudes de cambio y clasificación (~380 líneas, depende de: 2.6, 2.6d, 1.20b, 1.12b, 1.11b)
Meta: un cambio que reduce protección queda pendiente y sin firmar; uno que solo la aumenta lo firma una persona con TOTP. Reemplaza `SinglePersonGate` por `FourEyesGate`.
Specs: `product-security` "Cuatro ojos" ("Cambio que aumenta protección", "Falta el segundo aprobador", "Versión base cambiada", "Tenant con un solo usuario elegible"); design §18.1.
- [ ] 2.6e.1 Test primero: bajar Critical de 95 a 90 con TOTP firma sin segundo aprobador; un cambio con reducciones queda `pending` y no se firma; un tenant con un único owner y sin approver recibe "falta un segundo usuario elegible"; a las 24 h pasa a `expired`; si se publica N+1 antes, pasa a `stale`
- [ ] 2.6e.2 Migración `*_change_requests.sql`: `change_requests` (`base_version`, `diff`, `diff_hash`, `reductions`, `requested_by`, `status`, `expires_at`, `used_at`) con RLS
- [ ] 2.6e.3 `FourEyesGate`: `policyguard.Classify` y `DiffHash`, `RequireRecentTOTP` del solicitante, firma directa o `pending`; el segundo usuario elegible puede ser el dueño del negocio o un operador del proveedor dado de alta como approver del tenant (sin atajo por `platform_admin`)
- [ ] 2.6e.4 `GET /policies/changes` y `GET /policies/changes/{id}` (diff con reducciones resaltadas) y job del worker que vence a las 24 h
- [ ] 2.6e.5 Activar `FOUR_EYES_ENFORCED=true` y agregar al OpenAPI las rutas y schemas de solicitudes
- [ ] 2.6e.6 Auditar solicitud, vencimiento y `stale`
Tests: integración Postgres; unit del servicio con reloj inyectado.

### PR 2.6f Cuatro ojos 2/3: aprobación y firma (~340 líneas, depende de: 2.6e)
Meta: un SEGUNDO usuario aprueba con TOTP; la aprobación se usa una sola vez y se ata a versión base y diff.
Specs: `product-security` "Cuatro ojos" ("Allowlist aprobada por un segundo usuario", "Autoaprobación", "Aprobador sin rol", "Aprobación reutilizada").
- [ ] 2.6f.1 Test primero: un approver distinto con TOTP aprueba y se firma N+1 con `requested_by` y `approved_by`; el mismo usuario (otra sesión o dispositivo) es rechazado y auditado; `analyst` y `viewer` reciben 403 y el pedido sigue pendiente; reenviar la aprobación para otro diff o la misma versión se rechaza y audita
- [ ] 2.6f.2 `POST /policies/changes/{id}/approve` y `/reject`: `UPDATE ... SET used_at` atómico con `status='pending'`, `base_version` vigente y `diff_hash` igual; rol approver u owner, mismo tenant, distinto del solicitante, TOTP reciente
- [ ] 2.6f.3 Al aprobar, llamar a `PublishPolicy` (1.20) y auditar a ambos actores en `audit_log`
- [ ] 2.6f.4 Emitir el evento de dominio `policy_reduction_signed` para el aviso fuera de banda (2.13c)
- [ ] 2.6f.5 Test de concurrencia: dos aprobaciones simultáneas firman una sola versión
Tests: integración Postgres.

### PR 2.6g Cuatro ojos 3/3: allowlist, `protegido` y `mgmt_ips` como solicitudes (~250 líneas, depende de: 2.6f, 1.19)
Meta: las acciones que reducen protección y que en E1 aplicaba una persona pasan al flujo de segunda aprobación; la etiqueta llega al agente recién al aprobarse.
Specs: `incident-management` "Etiqueta `protegido`" (llega tras el cambio aprobado en E2); `web-console` "Gestión de protegido"; design §18.1 (quien pide: owner, o analyst desde "falso positivo, agregar a allowlist").
- [ ] 2.6g.1 Test primero: `owner` marca `protegido` y queda pendiente hasta que un approver distinto apruebe; el agente no recibe la etiqueta antes; quitar `protegido` o una entrada de allowlist aumenta protección y lo hace una persona; agregar `mgmt_ips` queda pendiente
- [ ] 2.6g.2 `PUT /hosts/{id}/protected`, CRUD de `allowlist_entries`, rollback y `POST /policies` (1.20b) pasan por `FourEyesGate`
- [ ] 2.6g.3 El falso positivo del `analyst` crea un pedido de allowlist prearmado
- [ ] 2.6g.4 `PUT /hosts/{id}/protected` devuelve 202 con el id del pedido
Tests: integración con RLS y roles.

### PR 2.7 Break-glass offline (~380 líneas, depende de: 2.3, 2.6)
Meta: código HMAC ligado a `host_id + isolation_id`.
Specs: `host-isolation` "Break-glass offline".
- [ ] 2.7.1 Test primero: código válido libera, inválido o de otro aislamiento no; uso queda auditado y se sube al reconectar
- [ ] 2.7.2 Crear `shield-agent breakglass` (challenge corto, HMAC-SHA256 truncado a 10 dígitos, secreto con DPAPI)
- [ ] 2.7.3 Servidor: endpoint web que calcula el código (rol `owner`/`approver` + TOTP) y lo audita
- [ ] 2.7.4 Crear `docs/runbooks/break-glass.md` (incluye remoción manual de filtros y el límite SYSTEM)
- [ ] 2.7.5 Test de laboratorio: host aislado sin red se libera en el momento
Tests: unit del HMAC; laboratorio.

### PR 2.8 Kill switch en el servidor (~350 líneas, depende de: 2.6, 1.12b, 2.6e)
Meta: epoch firmado, broadcast, confirmación y alerta a los 60 s.
Specs: `host-isolation` "Kill switch" (en servidor); `web-console` "Kill switch activado".
- [ ] 2.8.1 Test primero: activar sube `killswitch_epoch`, publica `ctl.broadcast` firmado en cuentas afectadas (global = todas) y audita; lo activa una sola persona con TOTP, sin segundo aprobador
- [ ] 2.8.2 Handlers `POST /killswitch` con scope global, tenant u host (`RequireRecentTOTP` de 1.12b, `platform_admin` para global); emite el evento de dominio `killswitch_activated` para el aviso de E2 (2.17b)
- [ ] 2.8.3 Heartbeat devuelve epoch nuevo; marca confirmados y alerta a los que no confirman en 60 s
- [ ] 2.8.4 Permitir `auto_response_enabled` por tenant (quita el rechazo de 1.20.5) solo si `FOUR_EYES_ENFORCED=true` (2.6e) y con advertencia si no hay contacto secundario
Tests: integración con NATS y Postgres.

### PR 2.9 Kill switch en el agente (~250 líneas, depende de: 2.5, 2.8)
Meta: modo efectivo a sombra en <= 60 s sin liberar hosts.
Specs: `host-isolation` "Kill switch con host aislado", "Agente sin conexión durante el kill switch".
- [ ] 2.9.1 Test primero: epoch nuevo da modo efectivo sombra; filtros WFP siguen; comando manual firmado sigue ejecutándose
- [ ] 2.9.2 Procesar `ctl.broadcast` y `killswitch_epoch` del heartbeat (verificar sobre firmado)
- [ ] 2.9.3 Agente offline aplica el epoch al reconectar
- [ ] 2.9.4 Test de laboratorio: apply en <= 60 s
Tests: unit y laboratorio.

## 9. Aprobación humana

### PR 2.9b Rotación de la clave de tenant y re-enrolamiento (~380 líneas, depende de: 1.15, 1.29, 1.13b)
Meta: reemplazar la clave de firma de un tenant, de rutina o por compromiso. Importa desde que la clave firma órdenes de aislamiento.
Specs: `product-security` "Divulgación y respuesta a compromiso de plataforma" ("Simulacro de clave de tenant filtrada"); design §18.9 punto 2.
- [ ] 2.9b.1 Test primero: tras `rotate-key --compromised` y el re-enrolamiento, el agente rechaza un sobre firmado con la clave vieja; la rotación de rutina (`kind=key_rotation` firmada por la clave vigente) se acepta y fija la nueva
- [ ] 2.9b.2 `shieldd tenant rotate-key [--compromised]`: genera la clave nueva y, con `--compromised`, revoca la vieja sin firmar nada con ella
- [ ] 2.9b.3 Sobre `kind=key_rotation` firmado por la clave vigente (rotación de rutina), con `seq`
- [ ] 2.9b.4 Agente: aceptar `key_rotation`; `shield-agent enroll --force` con un token nuevo reemplaza la clave fijada del tenant y los certificados
- [ ] 2.9b.5 Revocar los certificados de agente emitidos bajo la clave comprometida
- [ ] 2.9b.6 Auditar en servidor y en la auditoría local (1.8b)
Tests: integración server + agente con fakes; flujo en Linux.

### PR 2.9c Rotación de CA emisora y simulacro de compromiso (~330 líneas, depende de: 2.9b, 1.34b, 1.36, 2.7)
Meta: respuesta ensayada antes del primer cliente pago.
Specs: `product-security` "Divulgación y respuesta a compromiso de plataforma" ("Simulacro de clave de tenant filtrada"); design §18.9.
- [ ] 2.9c.1 Test primero (integración): durante la rotación de CA emisora, agentes con certificado de la CA vieja y de la nueva conectan; con `--compromised` el de la vieja se rechaza
- [ ] 2.9c.2 `shieldd pki rotate-issuer [--compromised]`: emite una CA emisora nueva desde la raíz offline; Caddy confía en ambas durante la transición
- [ ] 2.9c.3 Escenario `lab/Invoke-LabScenario.ps1 -Scenario key-compromise`: clave de tenant "filtrada", re-enrolamiento de los agentes, rechazo de sobres con la clave vieja, duración registrada; incluye el paso de hosts aislados con break-glass (2.7)
- [ ] 2.9c.4 Quitar de `docs/runbooks/platform-compromise.md` las marcas "disponible desde ..." y agregar la verificación de la auditoría local y de la copia externa (C5, 2.6c)
- [ ] 2.9c.5 Registrar el simulacro en el PR (requisito antes del primer cliente pago)
Tests: integración con PKI; simulacro de laboratorio registrado.

### PR 2.10 Dispositivos y challenge (~390 líneas, depende de: 2.6, 1.12)
Meta: registro de dispositivo P-256 y challenge de un solo uso.
Specs: `mobile-approval` "Registro y revocación de dispositivos" ("Teléfono perdido"), "Challenge firmado" (emisión).
- [ ] 2.10.1 Test primero: dispositivo revocado no puede pedir challenge; nonce de 32 bytes con TTL 120 s
- [ ] 2.10.2 Handlers de registro, listado y revocación de dispositivos (solo `owner`/`approver`)
- [ ] 2.10.3 Crear `server/internal/domain/approval.go` (estados pendiente, aprobado, denegado, vencido; payload canónico `shield-approval-v1\n...`)
- [ ] 2.10.4 Handler `POST /approvals/{id}/challenge`
Tests: unit del dominio; integración.

### PR 2.11 Decisión de aprobación y entrega de la orden (~380 líneas, depende de: 2.10, 2.5, 2.5b)
Meta: verificar ECDSA P-256, consumir nonce atómico y emitir `isolate` firmado.
Specs: `mobile-approval` "Aprobación válida", "Challenge repetido", "Challenge vencido", "Aprobado sin conexión"; `incident-management` "Critical en protegido".
- [ ] 2.11.1 Test primero: firma válida emite comando; nonce repetido, vencido, otro incidente, otro tenant o dispositivo no registrado se rechaza y audita
- [ ] 2.11.2 Handler `POST /approvals/{id}/decision` (verifica firma, rol, tenant, TTL; `UPDATE` atómico del nonce)
- [ ] 2.11.3 Insertar comando `isolate` firmado (Ed25519) y publicar nudge `cmd.<agent>`
- [ ] 2.11.4 Estado "pendiente de entrega" si el agente está offline, entrega al reconectar dentro de la vigencia
- [ ] 2.11.5 Rechazo crea falso positivo y sugerencia de allowlist
Tests: integración, incluido replay de la misma firma.

### PR 2.12 Adaptadores de push FCM y APNs (~350 líneas, depende de: 2.10)
Meta: push directo con payload genérico.
Specs: `mobile-approval` "Push de solicitud de aprobación".
- [ ] 2.12.1 Test primero (servidores falsos): el payload solo trae `approval_id` y texto genérico
- [ ] 2.12.2 Crear `server/internal/adapters/push/fcm.go` (HTTP v1) y `apns.go` (.p8)
- [ ] 2.12.3 Variables `PUSH_*` en `deploy/.env.example`
- [ ] 2.12.4 Cifrar `push_token_enc` en reposo
Tests: unit contra servidores falsos.

### PR 2.13 Worker de aprobaciones: escalamiento y fallas (~380 líneas, depende de: 2.11, 2.12)
Meta: `jobs.push`, poll de escalamientos, contactos primario y secundario.
Specs: `mobile-approval` "Escalamiento sin timeout destructivo" (los 2 escenarios), "Fallas de entrega"; `tenant-management` "Sin contacto secundario".
- [ ] 2.13.1 Test primero: a los N min se notifica al secundario y el host no se aísla; push rechazado muestra "push no entregado" y el escalamiento sigue
- [ ] 2.13.2 Crear `server/internal/app/escalation.go` (poll cada 10 s con función `SECURITY DEFINER`)
- [ ] 2.13.3 Contactos primario y secundario por tenant (migración y handlers)
- [ ] 2.13.4 Estado "sin respuesta" con repetición de alerta cada N min
- [ ] 2.13.5 Jobs `JOBS` en la cuenta `SHIELD` (work-queue `jobs.push`)
Tests: integración con reloj acelerado.

### PR 2.13b Adaptador SMTP y `jobs.mail` (~350 líneas, depende de: 2.13, 1.9b)
Meta: canal de email con TLS obligatorio, reintentos y estado visible. Lo usan el aviso fuera de banda y el reporte.
Specs: `product-security` "Aviso fuera de banda" ("Relay SMTP caído"; sin enlaces de acción ni tokens); design §18.3.
- [ ] 2.13b.1 Test primero (servidor SMTP falso): rechaza texto plano (TLS obligatorio); con el relay caído reintenta con backoff durante 24 h y marca "aviso no entregado"; el contenido solo lleva un enlace genérico a la consola, sin enlaces de acción ni tokens
- [ ] 2.13b.2 Crear `server/internal/adapters/mail/smtp.go` (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_FROM`, contraseña por `SMTP_PASSWORD_FILE`)
- [ ] 2.13b.3 Job `jobs.mail` en `JOBS` y tabla `notices` (estado, intentos, `delivered_at`, `failed_at`)
- [ ] 2.13b.4 Plantilla del aviso con `text/template` (tenant, acción, actor, aprobador, hora, IP de origen, resumen del diff, enlace genérico)
- [ ] 2.13b.5 `GET /notices?status=failed` para la consola
Tests: unit con servidor SMTP falso; integración del worker.

### PR 2.13c Disparadores del aviso: políticas, owners y dispositivos (C3) (~300 líneas, depende de: 2.13b, 2.6f, 1.12b, 2.10)
Meta: un email a TODOS los owners activos, sin importar la sesión que hizo el cambio.
Specs: `product-security` "Aviso fuera de banda" ("Sesión secuestrada reduce protección", "Cambio del email de un owner", "Dispositivo móvil registrado"); decisión C3.
- [ ] 2.13c.1 Test primero: una versión firmada con reducciones avisa a ambos owners en <= 5 min; el cambio del email de un owner avisa a la dirección anterior y a los demás; el registro de un dispositivo móvil (C3) avisa a todos los owners aunque haya pasado login y TOTP; si el relay cae, la acción se completa igual
- [ ] 2.13c.2 Suscribirse a los eventos `policy_reduction_signed` (2.6f), `owner_changed` (1.12b) y `device_registered` (2.10)
- [ ] 2.13c.3 Capturar el email anterior antes de aplicar el cambio
- [ ] 2.13c.4 Auditar cada aviso (enviado o fallido)
Tests: integración con SMTP falso y reloj acelerado.

### PR 2.14 Mobile: login, TOTP y registro de dispositivo (~380 líneas, depende de: 1.2, 2.10)
Meta: Expo dev build que firma P-256 con biometría.
Specs: `mobile-approval` "Registro de dispositivos"; abre decisión [NV] de librería.
- [ ] 2.14.1 Decidir librería de firma en hardware (por ejemplo `react-native-biometrics`) y fallback `expo-secure-store`; anotar la decisión en el PR [NV]
- [ ] 2.14.2 Crear `mobile/` Expo (dev build, TS) con login + TOTP y cliente tipado
- [ ] 2.14.3 Registro del dispositivo (par P-256, token push nativo con `getDevicePushTokenAsync`)
- [ ] 2.14.4 Jest (`jest-expo`) con firma fake
Tests: `pnpm --filter mobile test`.

### PR 2.15 Mobile: pantalla de aprobación (~350 líneas, depende de: 2.14, 2.11)
Meta: ver el detalle, firmar el payload canónico y enviar.
Specs: `mobile-approval` "Aprobación válida", "Biometría fallida", "Challenge vencido".
- [ ] 2.15.1 Test primero (Jest): payload canónico idéntico al del servidor (vector compartido); biometría fallida no firma y la solicitud sigue pendiente
- [ ] 2.15.2 Pantalla de detalle (host, si es `protegido`, impacto) y botones aprobar o denegar; nada se aprueba desde la notificación
- [ ] 2.15.3 Manejo de challenge vencido ("vencido", se escala)
- [ ] 2.15.4 Prueba manual en dispositivo real (biometría)
Tests: Jest; manual en hardware.

### PR 2.16 Web E2: auditoría, liberar y aprobaciones (~380 líneas, depende de: 1.39b, 2.6, 2.6c, 2.11)
Meta: controles de respuesta en la consola.
Specs: `web-console` "Liberar host"; `incident-management` "Aprobación vence" (vista); `incident-reporting` "Consulta posterior".
- [ ] 2.16.1 Test primero: liberar pide TOTP (una sola persona, sin segundo aprobador) y emite la orden firmada y el evento `release_issued`; sin TOTP válido no emite y se audita el intento
- [ ] 2.16.2 Vista de auditoría (solo lectura) con verificación de la cadena de hashes y estado de la copia externa (2.6c)
- [ ] 2.16.3 Botón liberar host con re-auth TOTP y estado de entrega
- [ ] 2.16.4 Estados de aprobación en el incidente (pendiente, aprobado, denegado, vencido, sin respuesta, "push no entregado")
Tests: Vitest.

### PR 2.17 Web E2: kill switch, dispositivos y contactos (~340 líneas, depende de: 2.8, 2.13, 2.16)
Meta: operar kill switch y administrar dispositivos y contactos.
Specs: `web-console` "Kill switch activado"; `mobile-approval` "Registro y revocación".
- [ ] 2.17.1 Test primero: tras activar, muestra qué hosts volvieron a sombra y cuáles siguen pendientes
- [ ] 2.17.2 Pantalla de kill switch (global, tenant, host) con TOTP
- [ ] 2.17.3 Pantallas de dispositivos (revocar) y de contactos primario y secundario
- [ ] 2.17.4 Advertencia al activar auto-aislamiento sin secundario
Tests: Vitest; e2e Playwright de kill switch.

### PR 2.17c Web E2: cambios pendientes y aprobación (~300 líneas, depende de: 1.39, 2.6f, 1.18b)
Meta: el segundo aprobador ve el diff, las reducciones resaltadas y aprueba con TOTP.
Specs: `product-security` "Cuatro ojos" (vista); `web-console` "Gestión de protegido" (la marca queda pendiente).
- [ ] 2.17c.1 Test primero: un aprobador distinto ve el diff con reducciones resaltadas y aprueba con TOTP; el solicitante no ve el botón de aprobar; un pedido `stale` o `expired` no se aprueba y ofrece "rehacer"; un tenant con un único usuario elegible muestra el aviso
- [ ] 2.17c.2 Pantalla "Cambios pendientes" (lista, detalle, diff, aprobar o rechazar con diálogo de TOTP)
- [ ] 2.17c.3 Aviso de onboarding: "se necesitan dos usuarios elegibles para reducir protección"
- [ ] 2.17c.4 "Marcar protegido" y allowlist muestran "pendiente de segunda aprobación"
- [ ] 2.17c.5 E2E Playwright: solicitar, aprobar con otro usuario y ver la política publicada
Tests: Vitest con mock del contrato; Playwright.

### PR 2.17b Disparadores del aviso: kill switch y liberación (~250 líneas, depende de: 2.13b, 2.8, 2.16)
Meta: las acciones de emergencia las hace una persona, pero siempre avisan fuera de banda; una falla de envío se ve en la consola.
Specs: `product-security` "Acciones de emergencia con una sola persona" ("Kill switch durante un incidente", "Liberación sin TOTP"); "Aviso fuera de banda" ("Relay SMTP caído", kill switch global).
- [ ] 2.17b.1 Test primero: el kill switch de un tenant avisa a sus owners; el global avisa a los owners de todos los tenants y a los `platform_admin`; la liberación avisa; con el relay caído el kill switch se aplica igual y la consola muestra "aviso no entregado"
- [ ] 2.17b.2 Suscribirse a `killswitch_activated` (2.8) y `release_issued` (2.16)
- [ ] 2.17b.3 Web: banner "aviso no entregado" con reintento (usa `GET /notices?status=failed`)
- [ ] 2.17b.4 E2E Playwright: un owner activa el kill switch con TOTP sin segundo aprobador y el aviso queda registrado
Tests: Vitest e integración.

## 10. Reporte, feed y cierre

### PR 2.18 Reporte por plantilla (~350 líneas, depende de: 2.11, 1.18, 2.13b)
Meta: Markdown + JSON en <= 60 s, sin LLM.
Specs: `incident-reporting` "Reporte base por plantilla", "Reporte ante contención parcial", "Persistencia y auditoría del reporte".
- [ ] 2.18.1 Test primero: reporte con todos los campos; en protegido dice "pendiente de aprobación" y no "aislado"; `LLM_ENABLED=false` lo genera igual
- [ ] 2.18.2 Crear `server/internal/app/report.go` con `text/template` (host, horarios, curva, señales, acciones, estado, checklist)
- [ ] 2.18.3 Job `jobs.report` al pasar a `contained` o Critical; guardar en `reports` y auditar envío
- [ ] 2.18.4 Envío a los contactos del tenant con el adaptador `mail` de 2.13b y vista en el incidente
- [ ] 2.18.5 Test de integración que mide <= 60 s
Tests: integración del worker.

### PR 2.19 Narrativa Claude opcional (~380 líneas, depende de: 2.18)
Meta: narrativa asíncrona, opt-in, sin tools.
Specs: `incident-reporting` "Narrativa LLM opt-in", "Falla del LLM no bloquea el reporte".
- [ ] 2.19.1 Test primero: sin opt-in no sale ninguna solicitud; con opt-in el pedido solo contiene la lista blanca de campos (rutas reducidas a extensión y profundidad, strings <= 200 caracteres, dentro de `<untrusted_data>`)
- [ ] 2.19.2 Crear `server/internal/adapters/claude/` con `anthropic-sdk-go`, `CLAUDE_MODEL`, JSON Schema `{summary, timeline[], next_steps[], caveats}` con `additionalProperties:false`
- [ ] 2.19.3 Validar largos y revisar `stop_reason` antes de leer; timeout 60 s y 1 reintento
- [ ] 2.19.4 Render escapado con etiqueta "Generado por IA"; los hechos duros los pone la plantilla
- [ ] 2.19.5 Test: LLM caído deja reporte base y registra la falla
Tests: unit con servidor falso del proveedor.

### PR 2.20 Feed: descarga y bundle firmado (~400 líneas, depende de: 2.6, 1.17)
Meta: pull diario de abuse.ch y bundles versionados.
Specs: `threat-intel-feed` "Descarga diaria", "Falla del feed", "Feed inválido".
- [ ] 2.20.1 Test primero: descarga exitosa registra versión y cantidad; fallo conserva versión y audita; feed vacío o corrupto se rechaza
- [ ] 2.20.2 Crear `server/internal/adapters/abusech/` (export `recent.csv` con `Auth-Key`, backfill semanal por `get_siginfo`) [NV columnas y tag]
- [ ] 2.20.3 Crear `server/internal/app/feed.go`: SHA-256 deduplicados, TTL 180 días, tope 200.000, 3 reintentos con backoff de 1 h
- [ ] 2.20.4 Bundle base semanal + deltas diarios firmados con la clave de plataforma
- [ ] 2.20.5 Aviso "feed desactualizado" a las 72 h; todo detrás de `FEED_ENABLED`
- [ ] 2.20.6 Registrar el riesgo de licencia abierto (design §17) en el PR
Tests: unit con servidor falso; integración del cron.

### PR 2.21 Feed: distribución a los agentes (~280 líneas, depende de: 2.20, 1.30)
Meta: `GET agents.<dom>/v1/intel?have=<versión>` con mTLS.
Specs: `threat-intel-feed` "Distribución versionada" (ambos escenarios).
- [ ] 2.21.1 Test primero: agente con versión vieja recibe delta; desconectado al publicarse recibe la vigente
- [ ] 2.21.2 Handler `GET /v1/intel` (mTLS, solo lectura del `intel_bundles` global)
- [ ] 2.21.3 Cliente en el agente: pide, verifica firma de plataforma, guarda, reporta versión aplicada en el heartbeat
- [ ] 2.21.4 Firma inválida se rechaza y se avisa
Tests: integración.

### PR 2.22 Feed: coincidencia de hash en el agente (~300 líneas, depende de: 2.21, 1.28)
Meta: señal `intel_hash_match` evaluada localmente.
Specs: `threat-intel-feed` "Coincidencia de hash como señal" (ambos escenarios).
- [ ] 2.22.1 Test primero: hash del feed suma señal (77, High) y sola no llega a Critical; con comportamiento sí; hash allowlisted no suma
- [ ] 2.22.2 Set en memoria del último bundle válido
- [ ] 2.22.3 Hash de cada imagen nueva con caché, salteando archivos > 100 MB
- [ ] 2.22.4 Test de laboratorio: bundle de prueba firmado y cron acelerado llega a los agentes en <= 24 h
Tests: unit del score y laboratorio.

### PR 2.23 Bloqueo de SMB entrante por IP (~260 líneas, depende de: 2.2, 1.23)
Meta: atribución remota desde `canary_share_remote`.
Specs: `host-isolation` "Contención parcial"; design §10 fila "Bloqueo SMB entrante de una IP".
- [ ] 2.23.1 Test primero: share tocado por `System` bloquea SMB entrante solo desde la IP atribuida; el file server no se aísla
- [ ] 2.23.2 Atribución de IP cliente con log `Microsoft-Windows-SMBServer` [NV]
- [ ] 2.23.3 Filtro WFP de recepción para esa IP (liberable con `release` firmado)
- [ ] 2.23.4 Servidor pasa la atribución al host origen si está enrolado
Tests: integración y laboratorio.

### PR 2.24 Laboratorio E2, runbooks y criterios de cierre (~330 líneas, depende de: 2.4, 2.5b, 2.7, 2.9, 2.18, 2.22)
Meta: validar todos los criterios de éxito de E2.
Specs: `host-isolation` "Sin servidor"; criterios de éxito del proposal.
- [ ] 2.24.1 Escenarios de `lab/` : aislamiento <= 5 s p95 con y sin servidor, sobrevive a reinicio y kill, SMB abierto se corta en <= 1 s
- [ ] 2.24.2 Medir CPU < 2 % y RAM < 150 MB con y sin respuesta
- [ ] 2.24.3 Actualizar `docs/runbooks/rollback.md` con enforce, kill switch y desinstalación de filtros; aclarar que el aislamiento preventivo manual de un host sin evidencia local queda fuera del MVP (usar el firewall del cliente, C1)
- [ ] 2.24.4 Guía de paso a enforce por tenant (criterio de FP cumplido, hosts no críticos primero)
- [ ] 2.24.5 Test de reporte base <= 60 s tras aislar en laboratorio
- [ ] 2.24.6 Calibrar con los datos de sombra los valores INICIALES de `policyguard` (High 60 a 85, Critical 85 a 98, topes, decaimiento) y registrar el ajuste; si cambian, entran con un instalador nuevo (design §18.6)
- [ ] 2.24.7 Repasar la lista "Gates antes de vender" del proposal (pentest, legal, OV/EV, feed, passkeys C4, copia externa de auditoría C5, instalador PowerShell del servidor firmado, design §19.7) y dejar el estado de cada una; confirmar que el simulacro de 2.9c está registrado
Tests: corridas registradas en el PR.

---

## Mapa de dependencias (resumen)

| Slice | Depende de |
|-------|-----------|
| 1.1a | nada |
| 1.1b | 1.1a (se mergea antes que todo lo demás) |
| 1.2, 1.3, 1.4b, 1.9 | 1.1b |
| 1.4 | 1.3 |
| 1.5 | 1.3 |
| 1.5b | 1.5, 1.4b |
| 1.6 | 1.4, 1.5b |
| 1.7, 1.8 | 1.6 |
| 1.8b | 1.8, 1.5b |
| 1.9b, 1.10 | 1.9 |
| 1.11 | 1.10 |
| 1.11b | 1.11 |
| 1.12 | 1.11, 1.9b |
| 1.12b | 1.12, 1.11b |
| 1.13 | 1.9, 1.9b |
| 1.13b | 1.13, 1.12 |
| 1.14 | 1.13 |
| 1.15 | 1.2, 1.12, 1.13, 1.14 |
| 1.16 | 1.10, 1.14 |
| 1.17, 1.18 | 1.16 |
| 1.18b | 1.16, 1.11b, 1.8b |
| 1.19 | 1.18 |
| 1.20 | 1.17, 1.19, 1.4b, 1.11b |
| 1.20b | 1.20, 1.12b, 1.11b |
| 1.21 | 1.6 |
| 1.22 | 1.21 |
| 1.23, 1.24, 1.25, 1.28 | 1.6 y 1.22 |
| 1.23b | 1.23 |
| 1.26, 1.27 | 1.6 |
| 1.29 | 1.8, 1.15 |
| 1.30 | 1.8, 1.16, 1.17, 1.29 |
| 1.31 | 1.8b, 1.21, 1.23, 1.23b, 1.24 a 1.28, 1.30 |
| 1.32, 1.36 | 1.31 |
| 1.33 | 1.31, 1.32 |
| 1.33b | 1.33 |
| 1.34 (alternativa Linux) | 1.9, 1.9b, 1.15 |
| 1.34u | 1.9b |
| 1.34v | 1.13, 1.34u |
| 1.34w | 1.34u |
| 1.34x | 1.34v, 1.34w, 1.15b |
| 1.34y | 1.37, 1.34v |
| 1.34z | 1.34x, 1.34y, 1.13b |
| 1.34b | 1.34z |
| 1.34c | 1.34z, 1.13b |
| 1.35 | 1.33, 1.34z, 1.34b, 1.34c |
| 1.35b | 1.34b, 1.13b |
| 1.36b | 1.36, 1.33b |
| 1.37 | 1.2, 1.12b |
| 1.38 | 1.19, 1.20b, 1.37 |
| 1.39 | 1.38, 1.20b |
| 1.39b | 1.39, 1.18b, 1.12b |
| 1.40 | 1.34, 1.34y, 1.39b |
| 2.1b | 2.1, 1.4b |
| 2.2 | 2.1, 2.1b |
| 2.5 | 1.30, 2.3, 1.8b |
| 2.5b | 2.5, 1.8b |
| 2.6 | 1.18, 1.13, 1.11b |
| 2.6b | 1.11b, 1.9b, 1.17 |
| 2.6c | 2.6b |
| 2.6d | 1.4b, 1.5b, 1.8b |
| 2.6e | 2.6, 2.6d, 1.20b, 1.12b, 1.11b |
| 2.6f | 2.6e |
| 2.6g | 2.6f, 1.19 |
| 2.8 | 2.6, 1.12b, 2.6e |
| 2.9b | 1.15, 1.29, 1.13b |
| 2.9c | 2.9b, 1.34b, 1.36, 2.7 |
| 2.11 | 2.10, 2.5, 2.5b |
| 2.13b | 2.13, 1.9b |
| 2.13c | 2.13b, 2.6f, 1.12b, 2.10 |
| 2.16 | 1.39b, 2.6, 2.6c, 2.11 |
| 2.17b | 2.13b, 2.8, 2.16 |
| 2.17c | 1.39, 2.6f, 1.18b |
| 2.18 | 2.11, 1.18, 2.13b |
| 2.24 | 2.4, 2.5b, 2.7, 2.9, 2.18, 2.22 |
| Resto de E2 | ver cada slice |

## Riesgos de la cadena

| Riesgo | Efecto | Mitigación |
|--------|--------|-----------|
| 94 PRs en cadena con muchas pistas | Cuello de botella de revisión y rebases | `stacked-to-main` con PR tracker en borrador y pistas A, B, D, E en paralelo; `auto-chain` aplica un slice autónomo por vez |
| 1.2 depende de generadores [NV licencias] y del tamaño del generado | Puede pasar de 400 líneas | `linguist-generated`; si el lead no lo acepta, subir a `size:exception` solo para ese PR |
| Hallazgos [NV] (ETW, WFP, NATS por wss) | Pueden cambiar el diseño de 1.14, 1.22, 2.1 a 2.3 | Cada PR lleva su tarea de resolución y, si rompe el diseño, vuelve a `sdd-design` |
| Retrofit de auditoría (2.6.3) toca 1.18 | Cambios en código ya mergeado | `audit_log` ya existe desde 1.11b; el retrofit es solo de incidentes y los tests de 1.18 deben seguir verdes |
| Tamaño real de ETW (600 a 900 líneas) | 1.21 y 1.22 podrían exceder | Ya están cortados en dos; si hace falta, se parte `kernelprocess.go` a un tercero |
| En E1 un solo usuario con sesión robada puede cambiar allowlist o `protegido` | Distorsiona las métricas del piloto, sin efecto de respuesta (solo sombra) | Decisión del CISO: una persona + TOTP + auditoría; cuatro ojos entra con 2.6e a 2.6g, y 2.8.4 exige `FOUR_EYES_ENFORCED=true` antes de habilitar auto-respuesta |
| Cambiar de `SinglePersonGate` a `FourEyesGate` (2.6e) toca endpoints de 1.20b | Cambio de contrato (202 con id de pedido) | La interfaz `ChangeGate` aísla el cambio; la web de 1.38 y 1.39 se ajusta en 2.17c |
| Límites numéricos de `policyguard` mal calibrados | Rechazos de políticas legítimas o límites flojos | Son INICIALES (decisión del CISO): se calibran en sombra (2.24.6); un cambio exige instalador nuevo (§18.6) |
| El CI de seguridad bloquea todo desde 1.1b (falsos positivos de `gosec`, ruido de `govulncheck`) | Frena la cadena | Convención `#nosec Gxxx -- motivo` revisada por humano; `govulncheck` solo falla en alcanzables |
| Sin branch protection en el plan gratuito (SC-7) | Un push directo a `main` esquiva el CI | Convención de mergear solo con CI verde y revisión humana (1.1b.7); evaluar el plan pago antes de vender |
| La regla C1 (evidencia local >= Medium en 24 h) rechaza un aislamiento legítimo | Un analista no puede aislar un host sin evidencia | Decisión del CISO: queda fuera del MVP; usar el firewall del cliente; se revisa con C2 |
| Gates antes de vender (pentest, legal, OV/EV, feed, C4, C5, instalador PowerShell firmado) | Bloquean el primer cliente pago | No son código: se repasan en 2.24.7 |
| [NV] de Windows: NATS, Caddy y PostgreSQL como servicios con cuenta virtual y sin `SeImpersonatePrivilege`; modo desatendido del instalador de PostgreSQL | Pueden cambiar 1.34x | Cada uno tiene plan B en design §19.10 (WinSW, zip + `pg_ctl register`); el humo de 1.34z los confirma |
| El cargador inline con `strict-dynamic` rompe la hidratación de Next en algún motor | La consola no carga | E2E de 1.40 en tres motores; plan B `'self'` + hashes sin `unsafe-*`; Node como servicio solo como plan C (design §19.6) |
| Instalador cerca de las 400 líneas (1.34x, 1.34z) | Excede el presupuesto | Ya está partido en dos; si crece, PostgreSQL sale de 1.34x a un slice propio |
| Windows en español: nombres de grupos, reglas de firewall y subcategorías de auditoría localizados | Instalador o chequeo que fallan en el servidor del cliente | SID, `Name` de regla y GUID de `auditpol` siempre; Pester lo controla (1.34x.1, 1.34b.1) |
| Humo completo en `windows-latest` lento o inestable (descargas, PostgreSQL) | CI ruidoso | Solo manual y nocturno; los PR corren Pester y `-ValidateOnly`; `-BinaryCache` con caché de Actions |
| Export estático: sin rutas dinámicas con ID | Cambia la forma de las URLs de 1.38, 1.39 y 2.16 | Query string (`?id=`), anotado en cada slice |
