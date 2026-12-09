# Despliegue del plano de control en Windows Server

Instala el servidor de Ransomware Shield (API, worker, base de datos, consola web y canal de agentes) como servicios nativos de Windows, sin Docker. Para Linux con `docker compose`, ver [`docs/install.md`](../install.md).

Tiempo estimado: 30 minutos con los prerrequisitos listos.

## Qué queda instalado

| Servicio | Qué hace | Escucha |
|---|---|---|
| `ShieldPostgres` | PostgreSQL 18 con RLS por tenant | `127.0.0.1:5432` (solo local) |
| `ShieldControlPlane` | `shieldd all`: API, ingesta de eventos y worker | `127.0.0.1:8080` (app) y `127.0.0.1:8081` (agentes) |
| `ShieldCaddy` | TLS, consola web, mTLS de agentes | `:80` y `:443` (públicos) |
| Tarea `RansomwareShield-Backup` | `pg_dump` diario con retención de 14 días | n/a |

| Carpeta | Contenido |
|---|---|
| `C:\Program Files\RansomwareShieldServer\` | `shieldd.exe`, `caddy.exe`, consola web, scripts |
| `C:\ProgramData\RansomwareShieldServer\` | base (`pgdata`), `secrets`, `logs`, `backups`, `caddy`, `shieldd.env`. ACL: solo SYSTEM y Administrators |

Las carpetas del servidor están **separadas a propósito** de las del agente (`C:\Program Files\RansomwareShield\` y `C:\ProgramData\RansomwareShield\`): desinstalar el agente borra su carpeta de datos completa, y así nunca toca la base del servidor si los dos conviven en el mismo equipo.

## 1. Prerrequisitos

- Windows Server 2019 o 2022, con cuenta de Administrador.
- **Dos nombres DNS** apuntando a la IP pública del servidor: `app.<dominio>` (consola) y `agents.<dominio>` (agentes). La IP de `agents.<dominio>` tiene que ser **estable** y sin CDN delante.
- Puertos **80 y 443** abiertos desde Internet (ACME y agentes). Si es un piloto sin dominio público, usá `-TlsIssuer internal` (ver paso 4).
- Red de los clientes: salida 443 a `agents.<dominio>` **sin inspección TLS** (la inspección rompe el mTLS) y salida 443 a `app.<dominio>` para enrolar.
- Instalados en el servidor:
  - [Visual C++ Redistributable 2015-2022 x64](https://aka.ms/vs/17/release/vc_redist.x64.exe) (lo necesita PostgreSQL).
  - Binarios de PostgreSQL 18 para Windows ([EDB, zip de binarios](https://www.enterprisedb.com/download-postgresql-binaries)), descomprimidos en `C:\Program Files\PostgreSQL\18`. Verificá el `.sha256` publicado junto al zip.
  - Caddy lo baja el instalador del release oficial y verifica su SHA-512. Si el servidor no tiene salida a Internet, pasalo con `-CaddyExe`.

## 2. Compilar los binarios

En una máquina de desarrollo con Go 1.27+, Node 26+ y pnpm 12+, desde la raíz del repo:

```powershell
cd server; go build -trimpath -ldflags "-s -w" -o bin\shieldd.exe .\cmd\shieldd; cd ..
pnpm install --frozen-lockfile
pnpm --filter web build
```

Copiá al servidor la carpeta del repo (o al menos `deploy\`, `server\bin\shieldd.exe` y `web\out\`).

## 3. Instalar

En PowerShell **como Administrador**, desde `deploy\windows\`:

```powershell
.\Install-ControlPlane.ps1 `
  -AppDomain app.miempresa.com `
  -AgentsDomain agents.miempresa.com `
  -AcmeEmail infra@miempresa.com `
  -PublicIPs 203.0.113.10 `
  -PlatformAdminEmail admin@miempresa.com `
  -TenantName "Mi Empresa" -OwnerEmail owner@miempresa.com
```

El script:

1. Verifica prerrequisitos.
2. Crea las carpetas con ACL restringida.
3. Genera los secretos (`postgres_password`, `db_app_password`, `master_key`) en `secrets\`, **solo si no existen**.
4. Crea el cluster de PostgreSQL, lo registra como `ShieldPostgres` (cuenta Network Service) y crea la base `shield`.
5. Copia `shieldd.exe`, escribe `shieldd.env` (sin secretos: solo rutas `*_FILE`), corre `shieldd migrate` y `shieldd pki init`.
6. Te pide las contraseñas del `platform_admin` y del primer `owner` (mínimo 12 caracteres) y corre `shieldd bootstrap`. Las contraseñas viajan por un archivo temporal con ACL restringida que se borra al terminar. Para una instalación desatendida, pasá `-PlatformAdminPasswordFile` y `-OwnerPasswordFile` (archivos con ACL restringida; el script solo los lee, borralos vos después del primer login).
7. Registra y arranca `ShieldControlPlane` y espera `/api/v1/healthz`.
8. Copia la consola web, baja y verifica Caddy, valida el `Caddyfile` y registra `ShieldCaddy`.
9. Abre 80, 443 y el puerto propio de los dominios si lo tienen (por ejemplo 8443) en el Firewall de Windows, solo para `caddy.exe`. Con `-SkipFirewall` no lo toca.
10. Programa el backup diario.

Es idempotente: si lo corrés de nuevo (por ejemplo, para actualizar `shieldd.exe` o la web), reutiliza secretos, base, PKI y bootstrap.

> **Importante: CA raíz.** `pki init` deja la clave de la CA raíz en `C:\ProgramData\RansomwareShieldServer\offline-root\`. Movela a un medio externo (USB cifrado, bóveda) y **borrala del servidor**. Solo se necesita para emitir una CA de agentes nueva (ver `secrets.md`).

## 4. Piloto sin dominio público (TLS interno)

Con `-TlsIssuer internal`, Caddy emite certificados con su propia CA local y no hace falta `-AcmeEmail`. Si no tenés dos nombres DNS, usá el nombre del servidor para la consola y el mismo nombre con otro puerto para los agentes:

```powershell
.\Install-ControlPlane.ps1 -AppDomain srv-shield -AgentsDomain srv-shield:8443 -TlsIssuer internal `
  -PublicIPs 192.168.1.90 -AdminAllowedCidrs "192.168.1.0/24 127.0.0.1/32 ::1/128" `
  -PlatformAdminEmail admin@miempresa.com -TenantName "Mi Empresa" -OwnerEmail owner@miempresa.com
```

La raíz queda en `C:\ProgramData\RansomwareShieldServer\caddy\data\caddy\pki\authorities\local\root.crt`. Copiala a los equipos e instalá el agente con `-ServerCaFile` (ver paso 6). Los nombres tienen que resolver a este servidor en los equipos (DNS interno, NetBIOS en la misma LAN o archivo `hosts`). El navegador va a avisar que el certificado no es de confianza hasta que importes esa raíz en el equipo desde el que abrís la consola.

## 5. Primer ingreso

1. Abrí `https://app.<dominio>` e ingresá con el `owner`.
2. Enrolá TOTP: escaneá el QR con una app autenticadora (Google Authenticator, Microsoft Authenticator, 1Password). Es obligatorio para todos los roles.
3. En **Usuarios**, sumá al menos un segundo usuario con rol `approver` u `owner` (en Entrega 2 los cambios que reducen protección exigen dos personas).
4. En **Tokens**, generá tokens de enrolamiento (un solo uso, vencen en 72 h como máximo).

También se pueden generar desde el servidor, sin la consola (queda auditado con actor `cli`):

```powershell
& "C:\Program Files\RansomwareShieldServer\shieldd.exe" --env-file C:\ProgramData\RansomwareShieldServer\shieldd.env `
  enroll-token create --tenant "Mi Empresa" --count 10 --ttl-hours 24 --out C:\ProgramData\RansomwareShieldServer\secrets\tokens.txt
```

## 6. Instalar el agente en un equipo

En el equipo (Windows 10/11 o Server 2016+), como Administrador, con `shield-agent.exe`, `shield-watchdog.exe` e `install-agent.ps1` en la misma carpeta:

```powershell
.\install-agent.ps1 -ServerUrl https://app.miempresa.com -Token <token>
# piloto con TLS interno:
.\install-agent.ps1 -ServerUrl https://app.miempresa.com -Token <token> -ServerCaFile .\root.crt
```

En menos de un minuto el equipo aparece en **Hosts** con score 0, en línea y con la política aplicada. La Entrega 1 es **solo modo sombra**: el agente detecta y registra lo que *habría* hecho, nunca aísla ni mata procesos.

## 7. Verificación

```powershell
Get-Service ShieldPostgres, ShieldControlPlane, ShieldCaddy
Invoke-RestMethod http://127.0.0.1:8080/api/v1/healthz
Invoke-WebRequest https://app.miempresa.com -UseBasicParsing | Select-Object StatusCode
# Sin certificado de cliente, el canal de agentes tiene que rechazar:
curl.exe -sS -o NUL -w "%{http_code}`n" https://agents.miempresa.com/v1/agent/policy
```

| Chequeo | Esperado |
|---|---|
| Los tres servicios | `Running` |
| `healthz` | `status: ok` |
| Consola | 200 |
| Canal de agentes sin certificado | error de TLS (handshake rechazado) |
| `http://app.<dominio>` | redirige a HTTPS |

## 8. Operación

| Tarea | Cómo |
|---|---|
| Logs de shieldd | `C:\ProgramData\RansomwareShieldServer\logs\` |
| Logs de Postgres | `...\Server\pgdata\log\` |
| Backup manual | `& "C:\Program Files\RansomwareShieldServer\Backup-ControlPlane.ps1"` |
| Restaurar | [`restore.md`](restore.md) |
| Actualizar shieldd o web | compilar de nuevo y volver a correr `Install-ControlPlane.ps1` con los mismos parámetros |
| Restringir la consola a la oficina o VPN | `-AdminAllowedCidrs "190.0.2.0/24 10.8.0.0/16"` y volver a correr el instalador |
| Quitar todo (conserva datos) | `.\Uninstall-ControlPlane.ps1` |
| Quitar todo y borrar datos | `.\Uninstall-ControlPlane.ps1 -RemoveData` (irreversible) |

## 9. Rollback

Ver [`rollback.md`](rollback.md). Resumen: si una versión nueva de `shieldd` falla, reinstalá el binario anterior con el mismo comando del paso 3. Si una migración rompió datos, restaurá el último backup con `Restore-ControlPlane.ps1`.

## Problemas comunes

| Síntoma | Causa probable | Qué hacer |
|---|---|---|
| `postgres.exe` termina con código `-1073741515` | falta Visual C++ Redistributable | instalarlo (prerrequisitos) |
| Caddy no obtiene certificado | DNS no apunta al servidor o el 80/443 está cerrado | revisar DNS y firewall perimetral; mientras tanto, `-TlsIssuer internal` |
| `shieldd` no arranca y el log nombra una variable | falta un valor en `shieldd.env` o un archivo de `secrets\` | completar y `Start-Service ShieldControlPlane` |
| El agente no enrola: error de certificado | piloto con TLS interno sin `-ServerCaFile` | reinstalar el agente con la raíz de Caddy |
| El host aparece "fuera de línea" | inspección TLS en el firewall del cliente | regla de bypass para `agents.<dominio>` |
