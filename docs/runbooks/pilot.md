# Piloto en modo sombra (Entrega 1)

Objetivo: calibrar la detección con datos reales sin ningún riesgo de cortar el negocio. En E1 el agente **nunca** aísla, mata procesos ni corta red: registra lo que *habría* hecho.

## Alcance (supuesto S6)

- Menos de 100 equipos Windows 10/11 y Server 2016+, con Defender activo (se usa como señal).
- 2 a 4 semanas de sombra antes de pensar en Entrega 2.

## Antes de empezar

- [ ] Servidor instalado y sano ([`deploy-windows.md`](deploy-windows.md) o [`../install.md`](../install.md)).
- [ ] Al menos dos usuarios con TOTP (owner + approver).
- [ ] Regla de bypass de inspección TLS para `agents.<dominio>` en el firewall del cliente.
- [ ] Lista de activos críticos (controlador de dominio, ERP, servidor de backup): se marcan **protegido** apenas enrolan.
- [ ] Lista de software de backup y sincronización del cliente (Veeam, OneDrive, etc.): candidatos a allowlist por firmante + ruta.

## Despliegue escalonado

| Semana | Equipos | Qué mirar |
|---|---|---|
| 1 | 5 equipos de IT | que enrolen, heartbeat estable, CPU del agente < 2 %, RAM < 150 MB |
| 2 | 25 % del parque | falsos High/Critical por tipo de señal |
| 3-4 | resto | tasa de Critical falsos por 100 hosts por semana |

## Calibración

- Cada incidente en sombra se cierra como **resuelto** (real) o **falso positivo**, con nota.
- Falsos positivos repetidos del mismo binario: allowlist por SHA-256 (si no se actualiza seguido) o firmante + ruta (si es software firmado instalado en `Program Files`). La consola no acepta rutas en TEMP, AppData, Descargas o el perfil.
- Criterio de cierre (proposal): **≤ 1 Critical falso por 100 hosts por semana**.
- Los límites de `policyguard` (umbrales, topes, decaimiento) son valores iniciales: se revisan con estos datos antes de E2.

## Prueba de detección (laboratorio, no producción)

En una VM descartable con el agente instalado, usá el simulador `tools/ransim` (ver su README): genera archivos propios en `C:\ransim\`, los cifra con una clave conocida y los restaura. Meta E1: Critical "habría aislado" en el 100 % de las corridas, ≤ 2 s p95 desde el canario.
