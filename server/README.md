# shieldd: plano de control (Entrega 1, modo sombra)

Un solo binario Go: API web/app, canal de agentes (HTTPS + mTLS), worker y CLI de operación. Arquitectura hexagonal: `internal/domain` (reglas puras), `internal/ports` (interfaces), `internal/app` (casos de uso y configuración), `internal/adapters/{postgres,pki,cryptox,httpapi}`, `cmd/shieldd`.

## Subcomandos

```
shieldd [--env-file <ruta>] <subcomando>

api          API web/app (SHIELD_API_LISTEN, /api/v1/*) y agentes (SHIELD_AGENT_LISTEN, /v1/agent/*)
worker       hosts sin contacto (cada 30 s), particiones y limpieza (cada hora)
all          api + worker
migrate      como el rol dueño: crea/actualiza shield_app, aplica migraciones, GRANT y particiones
pki init     CA raíz + CA emisora de agentes  [--export-root-dir <dir>] [--dev] [--force]
bootstrap    tenant de plataforma + platform_admin; opcional primer tenant + owner
             --platform-admin-email <e> [--platform-admin-password-file <f>]
             [--tenant-name <n> --owner-email <e> [--owner-password-file <f>]]
healthcheck  GET local /healthz (exit 0 = sano)
version
service      install | uninstall | start | stop   (Windows; servicio "ShieldControlPlane" = shieldd --env-file <f> all)
```

Las contraseñas nunca van como argumento: por archivo o por stdin (una por línea).

## Variables de entorno

| Variable | Default | Notas |
|---|---|---|
| `SHIELD_ENV` | `production` | `production` o `dev` (dev: cookies sin `Secure`, permite `pki init --dev`) |
| `SHIELD_DB_HOST` / `SHIELD_DB_PORT` / `SHIELD_DB_NAME` | — / `5432` / `shield` | |
| `SHIELD_DB_OWNER_USER` | `shield_owner` | rol dueño (migra); necesita CREATEROLE y BYPASSRLS (o superusuario) |
| `POSTGRES_PASSWORD_FILE` | — | contraseña del dueño (migrate, pki init) |
| `SHIELD_DB_APP_PASSWORD_FILE` | — | contraseña de `shield_app` (≥16 caracteres ASCII) |
| `SHIELD_DB_SSLMODE` | `prefer` | |
| `SHIELD_MASTER_KEY_FILE` | — | 32 bytes en base64 (`openssl rand -base64 32`) |
| `SHIELD_SECRETS_DIR` | — | `pki init` escribe ahí `agents_ca.pem` (para Caddy) y `root_ca.pem` |
| `SHIELD_APP_DOMAIN` / `SHIELD_AGENTS_DOMAIN` | — | `SHIELD_AGENTS_URL` (opcional) reemplaza `https://<agents domain>` |
| `SHIELD_PUBLIC_IPS` | vacío | IPs del servidor que van en `server_ips` de la política |
| `SHIELD_HEARTBEAT_SECONDS` | `15` | en línea = último heartbeat dentro de 3 × este valor |
| `SHIELD_API_LISTEN` / `SHIELD_AGENT_LISTEN` | `:8080` / `:8081` | |
| `SHIELD_AGENT_AUTH_MODE` | `proxy-header` | Caddy termina el mTLS y manda el certificado en `X-Shield-Client-Cert` (DER en base64); `direct-mtls` usa `SHIELD_AGENT_TLS_CERT_FILE` / `_KEY_FILE` |
| `SHIELD_TRUSTED_PROXY_CIDRS` | `127.0.0.1/32,::1/128` | únicas IPs de las que se acepta `X-Shield-Client-Cert` y `X-Forwarded-For` |
| `SHIELD_LOG_FILE` o `SHIELD_LOG_DIR` | stderr | logs JSON; el servicio de Windows usa `shieldd.log` junto al env file si no hay ninguna |
| `SHIELD_LOG_LEVEL` | `info` | |

Secretos solo por archivo (§18.5). En `production` shieldd no arranca si existe `SHIELD_MASTER_KEY`, `POSTGRES_PASSWORD` o `SHIELD_DB_APP_PASSWORD` en el entorno, ni (Linux) si un archivo secreto es legible por otros o escribible por el grupo. En ambos modos re-verifica el certificado de cada agente: cadena contra la CA emisora, vigencia, SAN URI `urn:shield:tenant:<t>:agent:<a>` y serial vigente del host.

## Puesta en marcha local (Windows, Postgres nativo)

```powershell
shieldd --env-file C:\shield\shieldd.env migrate
shieldd --env-file C:\shield\shieldd.env pki init --export-root-dir C:\shield\offline-root
shieldd --env-file C:\shield\shieldd.env bootstrap --platform-admin-email admin@x.com `
  --platform-admin-password-file C:\shield\tmp\p1 --tenant-name "Acme" --owner-email owner@acme.com --owner-password-file C:\shield\tmp\p2
shieldd --env-file C:\shield\shieldd.env all
```

Docker: `docker build -f server/Dockerfile .` desde la raíz del repo (imagen distroless, usuario 65532).

## Tests

```
go vet ./... && go test ./...
SHIELD_TEST_DB_URL=postgres://shield_owner:<pw>@127.0.0.1:5432/postgres?sslmode=disable go test -tags=integration ./...
```

Los de integración crean una base descartable (`shield_it_<random>`), corren `migrate` dos veces y la borran al final. El rol de la URL necesita CREATEDB, CREATEROLE y BYPASSRLS.
