# Secretos: inventario, backup y rotación

Design §18.5. Los secretos viven solo en archivos con permisos restringidos, nunca en `.env` ni en variables de entorno.

| Secreto | Dónde | Si se pierde | Si se filtra |
|---|---|---|---|
| `master_key` | `secrets/master_key` | no se pueden leer claves de firma, CA emisora ni secretos TOTP: hay que re-enrolar todo y resetear TOTP | rotar (abajo) y tratar como compromiso de plataforma |
| `postgres_password`, `db_app_password` | `secrets/` | se resetean con acceso local a Postgres | rotar |
| CA emisora de agentes (cifrada en la base) | tabla `pki` + `secrets/agents_ca.pem` | re-enrolar todos los agentes | [`platform-compromise.md`](platform-compromise.md) |
| CA raíz | **fuera del servidor** (medio externo) | no se puede emitir otra CA emisora sin re-enrolar | re-enrolar toda la flota |
| Claves Ed25519 por tenant (cifradas en la base) | tabla `tenant_keys` | re-enrolar los agentes del tenant | [`platform-compromise.md`](platform-compromise.md) |

## Backup cifrado de los secretos

Hacelo después de instalar y después de cada rotación. Usá [`age`](https://age-encryption.org) con la clave privada **fuera del servidor**:

```bash
# Linux
tar -C deploy -czf - secrets | age -r <clave-pública-age> > shield-secrets-$(date +%F).tar.gz.age
```

```powershell
# Windows Server
Compress-Archive C:\ProgramData\RansomwareShieldServer\secrets $env:TEMP\s.zip
age -r <clave-pública-age> -o shield-secrets-$(Get-Date -Format yyyy-MM-dd).zip.age $env:TEMP\s.zip
Remove-Item $env:TEMP\s.zip
```

Guardá el archivo cifrado fuera del servidor (bóveda, bucket con versionado). Para restaurar: `age -d -i <clave-privada> ...`.

## Rotación

| Qué | Cómo | Impacto |
|---|---|---|
| `db_app_password` | generar un valor nuevo en el archivo y correr `shieldd migrate` (actualiza la clave del rol) y reiniciar la API | segundos de caída de la API |
| `postgres_password` | `ALTER ROLE shield_owner PASSWORD '...'` con psql, actualizar el archivo, reiniciar | segundos |
| `master_key` | pendiente: `shieldd secrets rotate-master` (tarea 1.13b, re-cifra todo) | sin impacto en agentes |
| CA emisora | emitir otra desde la raíz offline; Caddy confía en las dos mientras los agentes renuevan su certificado (vida de 30 días) | sin impacto si no hay compromiso |

Cada rotación queda en la auditoría (anotá en el ticket quién y cuándo).
