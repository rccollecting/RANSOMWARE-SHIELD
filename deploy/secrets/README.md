# Secretos del plano de control

Esta carpeta guarda los valores secretos. Todo su contenido, salvo este README, lo ignora git. Compose monta cada archivo en solo lectura en `/run/secrets`; los servicios los leen con variables `*_FILE`. Con `SHIELD_ENV=production`, `shieldd` no arranca si encuentra un secreto como variable de entorno o un archivo legible por grupo u otros.

## Archivos esperados

| Archivo | Contenido | Quién lo lee |
|---|---|---|
| `master_key` | 32 bytes aleatorios en base64 | `api`, `ingest`, `worker`, `migrate` |
| `postgres_password` | contraseña del rol `shield_owner` | `shieldd` (uid 65532) |
| `postgres_superuser_password` | mismo valor que `postgres_password` | `postgres` (uid 70) |
| `db_app_password` | contraseña del rol `shield_app` | `shieldd` |
| `issuing.crt` | CA emisora de agentes (la escribe `shieldd pki init`) | `caddy`, `shieldd` |
| `issuing.key.enc` | clave de la CA emisora, cifrada con la master key | `shieldd` |
| `root.crt` | certificado de la CA raíz (solo el certificado) | `shieldd` |

`postgres_password` y `postgres_superuser_password` llevan el mismo valor en dos archivos porque los lee un uid distinto y `shieldd` exige que el archivo sea del usuario del proceso. Si cambiás uno, cambiá el otro.

La clave de la CA raíz (`root.key.enc`) NO va en el servidor: `pki init` la exporta y se guarda fuera de línea.

## Crear los archivos (ejemplo con marcadores, sin valores reales)

```sh
cd deploy/secrets
umask 077
openssl rand -base64 32 > master_key
openssl rand -base64 32 > postgres_password
cp postgres_password postgres_superuser_password
openssl rand -base64 32 > db_app_password
# issuing.crt, issuing.key.enc y root.crt: los genera `shieldd pki init`.
```

## Permisos (producción)

Cada archivo debe ser `0400` y del uid que lo lee:

```sh
chown 65532:65532 master_key postgres_password db_app_password issuing.crt issuing.key.enc root.crt
chown 70:70 postgres_superuser_password
chmod 0400 *
```

La carpeta no debe poder escribirse por grupo ni por otros (`chmod 0750 .`).

## Respaldo

Respaldá esta carpeta cifrada y fuera del servidor. Si se pierde la master key o la CA, hay que re-enrolar todos los agentes.
