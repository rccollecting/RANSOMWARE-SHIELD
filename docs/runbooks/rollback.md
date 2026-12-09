# Rollback

## Agente (equipos)

| Situación | Acción |
|---|---|
| Versión nueva del agente con problemas | Desinstalar (`shield-agent.exe uninstall`) e instalar la versión anterior con un token nuevo. La identidad se vuelve a emitir al enrolar. |
| El agente molesta en un equipo (CPU, falsos positivos) | En E1 es solo sombra: no bloquea nada. Agregá el proceso a la allowlist (por SHA-256 o firmante + ruta) o desinstalalo de ese equipo. |
| Quitar todo de un equipo | `shield-agent.exe uninstall`: borra servicios, canarios y datos. `--keep-data` conserva `C:\ProgramData\RansomwareShield\` para diagnóstico. |

Desinstalar borra los canarios que puso el agente. En Entrega 2 además borra sus filtros WFP; un kill switch NO libera hosts aislados (hace falta una orden firmada o break-glass).

## Política

Rollback = publicar una versión **nueva** con el cuerpo anterior (nunca se edita una versión ya firmada). En la consola: **Política**, copiar el JSON de la versión anterior y publicarlo. Los agentes la aplican en el próximo heartbeat.

## Servidor

| Situación | Windows Server | Linux |
|---|---|---|
| Binario nuevo de `shieldd` falla | volver a correr `Install-ControlPlane.ps1` con el `shieldd.exe` anterior | `git checkout <tag anterior> && docker compose build && docker compose up -d` |
| Una migración dañó datos | `Restore-ControlPlane.ps1` con el último backup previo a la actualización | [`restore.md`](restore.md) |
| Bajar el servidor sin perder datos | `Stop-Service ShieldCaddy, ShieldControlPlane` | `docker compose down` (sin `-v`) |

Mientras el servidor está caído, los agentes siguen con su última política en caché y acumulan eventos en el outbox local.
