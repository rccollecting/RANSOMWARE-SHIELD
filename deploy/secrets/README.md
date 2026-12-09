# Secretos del plano de control

Esta carpeta está ignorada por git (salvo este archivo). Docker compose la monta como secrets en `/run/secrets`. En Windows Server se usa `C:\ProgramData\RansomwareShieldServer\secrets`, con permisos solo para SYSTEM y Administrators.

| Archivo | Qué es | Cómo se genera |
|---|---|---|
| `postgres_password` | clave del rol `shield_owner` (dueño de las tablas, migra) | `openssl rand -base64 32 > postgres_password` |
| `db_app_password` | clave del rol `shield_app` (la API, sin BYPASSRLS) | `openssl rand -base64 32 > db_app_password` |
| `master_key` | 32 bytes en base64: cifra claves de firma, CA emisora y secretos TOTP | `openssl rand -base64 32 > master_key` |
| `agents_ca.pem` | cadena de la CA emisora de agentes (Caddy la usa para exigir mTLS) | la escribe `shieldd pki init` |

Reglas (design §18.5):

- Permisos `0400` en Linux (`chmod 0400 *`). Con `SHIELD_ENV=production`, `shieldd` no arranca si un archivo secreto es legible por otros.
- Nunca copies estos valores a `.env` ni a variables de entorno.
- La clave de la CA raíz NO vive acá: `shieldd pki init` la exporta a `offline-root/` y hay que moverla a un medio externo y borrarla del servidor.
- Respaldá esta carpeta **cifrada y fuera del servidor** (ver `docs/runbooks/secrets.md`). Si se pierde `master_key` o la CA, hay que re-enrolar todos los agentes.
