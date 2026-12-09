# Ransomware Shield

> Nombre provisorio.

Plataforma de ciberseguridad automatizada: detecta comportamiento de ransomware en la red y en los equipos de la empresa, **aísla el dispositivo infectado en segundos** y envía un informe inmediato. Panel de control web y mobile, pensada para ofrecerse a varios clientes desde una misma plataforma.

## Estado

🟢 **Entrega 1 implementada (modo sombra).** El agente detecta y registra lo que *habría* hecho; nunca aísla ni mata procesos. La Entrega 2 (respuesta: aislamiento WFP, aprobación móvil, kill switch, reportes, feed) sigue en `openspec/changes/mvp-detect-and-isolate/tasks.md`. Ajustes de implementación respecto del diseño: [`docs/decisions/0001-implementacion-e1.md`](docs/decisions/0001-implementacion-e1.md).

## Principios de diseño

- **El aislamiento se decide en el lugar.** El motor de detección corre junto a los equipos y actúa aunque se corte internet.
- **La IA no está en el camino del bloqueo.** La detección usa reglas y puntajes deterministas; la IA ordena alertas y redacta informes una vez que el equipo ya está aislado.
- **Termómetro de riesgo por equipo.** Severidad × confianza, acumulado en una ventana corta. Nivel Crítico → aislamiento automático.
- **Backups inmutables por diseño**, verificados por la plataforma.
- **Base de conocimiento al día** con fuentes de la comunidad (abuse.ch, SigmaHQ, YARA, Emerging Threats).

## Estructura

```
agent/                 Agente Windows (Go): sensores, score, política firmada, outbox
  cmd/shield-agent/    servicio + CLI (install, uninstall, status)
  cmd/shield-watchdog/
  packaging/           install-agent.ps1
server/                Plano de control (Go): shieldd api | worker | all | migrate | pki | bootstrap
  migrations/          SQL con RLS forzada por tenant
web/                   Consola (Next.js, export estático)
contracts/
  openapi/             shield.v1.yaml: fuente de verdad de la API
  gen/go/              tipos Go compartidos (shieldv1)
  gen/ts/              tipos TS generados (pnpm gen:ts)
  policyguard/         límites embebidos en el agente y clasificación de reducciones
deploy/                docker compose (Linux), Caddy, backup, scripts de Windows Server
docs/                  instalación, runbooks y decisiones (en español)
tools/ransim/          simulador de cifrado SOLO para laboratorio (-tags ransimlab)
openspec/              especificaciones y cambios (SDD)
```

## Desplegar

- Windows Server: [`docs/runbooks/deploy-windows.md`](docs/runbooks/deploy-windows.md)
- Linux con docker compose: [`docs/install.md`](docs/install.md)
- Piloto en sombra: [`docs/runbooks/pilot.md`](docs/runbooks/pilot.md)

## Desarrollo

Requisitos: Go 1.27+, Node 26+, pnpm 12+, PostgreSQL 18 (para tests de integración).

| Qué | Comando |
|---|---|
| Contratos y límites | `cd contracts/policyguard && go test ./...` |
| Unit del agente (cualquier SO) | `cd agent && go test ./internal/domain/... ./internal/app/...` |
| Agente completo (Windows) | `cd agent && go test ./...` |
| Integración Windows (admin) | `cd agent && go test -tags=integration ./internal/adapters/windows/...` |
| Unit del servidor | `cd server && go test ./...` |
| Integración del servidor | `cd server && SHIELD_TEST_DB_URL=postgres://... go test -tags=integration ./...` |
| Web | `pnpm --filter web test` y `pnpm --filter web build` |
| Tipos TS desde el OpenAPI | `pnpm gen:ts` |

## Seguridad del repositorio

- Este repositorio debe ser **privado**.
- Nunca subir secretos, capturas de red (`.pcap`) ni muestras de malware: están bloqueados en `.gitignore`.
- Para reportar vulnerabilidades, ver [`SECURITY.md`](SECURITY.md). Modelo de amenazas en [`docs/security/threat-model.md`](docs/security/threat-model.md).
