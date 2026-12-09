# Ransomware Shield

> Nombre provisorio.

Plataforma de ciberseguridad automatizada: detecta comportamiento de ransomware en la red y en los equipos de la empresa, **aísla el dispositivo infectado en segundos** y envía un informe inmediato. Panel de control web y mobile, pensada para ofrecerse a varios clientes desde una misma plataforma.

## Estado

🟡 **Fase de especificación.** Todavía no hay código: el alcance de la primera versión se está definiendo con Spec-Driven Development (SDD).

## Principios de diseño

- **El aislamiento se decide en el lugar.** El motor de detección corre junto a los equipos y actúa aunque se corte internet.
- **La IA no está en el camino del bloqueo.** La detección usa reglas y puntajes deterministas; la IA ordena alertas y redacta informes una vez que el equipo ya está aislado.
- **Termómetro de riesgo por equipo.** Severidad × confianza, acumulado en una ventana corta. Nivel Crítico → aislamiento automático.
- **Backups inmutables por diseño**, verificados por la plataforma.
- **Base de conocimiento al día** con fuentes de la comunidad (abuse.ch, SigmaHQ, YARA, Emerging Threats).

## Estructura

```
agent/                 Agente de endpoint (Go; adaptadores Windows)
server/                Plano de control (Go)
contracts/             OpenAPI y tipos generados (contracts/gen/**)
tools/ransim/          Simulador de laboratorio (módulo aparte, tag ransimlab)
web/  mobile/          Consola web y app mobile (pnpm workspaces)
go.work                Une los módulos Go
openspec/              Especificaciones y cambios (SDD)
docs/                  Modelo de amenazas y documentación
```

## Comandos de test

| Qué | Comando |
|---|---|
| Unit del agente (cualquier SO) | `cd agent && go test ./internal/domain/... ./internal/app/...` |
| Agente completo (Windows) | `cd agent && go test ./...` |
| Unit del servidor | `cd server && go test ./...` |
| Lint Go | `golangci-lint run ./...` en cada módulo Go |
| Lint y tipos TS | `pnpm -r lint` y `pnpm -r typecheck` |

Se usa pnpm 12 vía corepack (`packageManager` fijado en `package.json`).

## Convenciones de CI y seguridad

- **Merge**: solo con CI en verde y revisión humana. El plan gratuito de GitHub no ofrece branch protection en repos privados, así que esta convención es el control (SC-7).
- **`#nosec` justificado**: gosec falla ante hallazgos de severidad alta. Se suprime únicamente con `// #nosec G304 -- motivo concreto` (regla y motivo siempre).
- **Actualizar una acción**: todo `uses:` va fijado a un SHA completo de 40 hex con el tag en un comentario. Para subir de versión: `git ls-remote --tags https://github.com/<owner>/<repo>`, tomar el SHA del commit (el de la línea `^{}` si el tag es anotado), reemplazarlo junto con el comentario y correr `bash scripts/check-pinned-actions.sh`. Dependabot propone estos cambios cada semana.
- **Escaneos**: `govulncheck` (vulnerabilidad alcanzable), `gosec`, `gitleaks` (diff del PR; historial completo cada semana en `security-weekly.yml`) y `pnpm audit --audit-level high`. Ninguno se instala localmente: corren en CI.
- **Autotest**: el workflow manual `security-selftest.yml` confirma que `govulncheck` y `gitleaks` siguen detectando lo esperado (módulo vulnerable en `scripts/testdata/vulnmod` y una clave falsa generada en el momento, nunca commiteada).

## Seguridad del repositorio

- Este repositorio debe ser **privado**.
- Nunca subir secretos, capturas de red (`.pcap`) ni muestras de malware: están bloqueados en `.gitignore`.
- Para reportar vulnerabilidades, ver [`SECURITY.md`](SECURITY.md). Modelo de amenazas en [`docs/security/threat-model.md`](docs/security/threat-model.md).
