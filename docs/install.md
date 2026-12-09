# Instalación del plano de control en Linux (docker compose)

Para Windows Server nativo, ver [`runbooks/deploy-windows.md`](runbooks/deploy-windows.md). Meta (spec `control-plane-deployment`): servidor sano en menos de 30 minutos en un Linux limpio.

## Requisitos

| Qué | Detalle |
|---|---|
| Servidor | Linux x86_64 (Ubuntu 24.04 o Debian 12 probados), 2 vCPU, 4 GB RAM, 40 GB de disco, para menos de 100 equipos |
| Software | Docker Engine 27+ con el plugin `docker compose` |
| DNS | `app.<dominio>` y `agents.<dominio>` apuntando a una IP pública **estable**, sin CDN delante |
| Puertos de entrada | 80 y 443 TCP |
| Red de cada cliente | salida 443 a `agents.<dominio>` **sin inspección TLS** (la inspección rompe el mTLS: pedí una regla de bypass en su firewall), salida 443 a `app.<dominio>` para enrolar, y DNS estable |

## 1. Código y configuración

```bash
git clone <repo> ransomware-shield && cd ransomware-shield/deploy
cp .env.example .env
nano .env    # dominios, ACME_EMAIL, SHIELD_PUBLIC_IPS
```

Si falta una variable obligatoria, `docker compose` falla nombrándola.

## 2. Secretos (solo por archivo)

```bash
cd secrets
openssl rand -base64 32 | tr -d '\n' > postgres_password
openssl rand -base64 32 | tr -d '\n' > db_app_password
openssl rand -base64 32 | tr -d '\n' > master_key
touch agents_ca.pem      # lo completa `pki init` en el paso 4
sudo chown root:65532 postgres_password db_app_password master_key agents_ca.pem
sudo chmod 0440 postgres_password db_app_password master_key agents_ca.pem
cd ..
```

`shieldd` corre como el usuario 65532 dentro del contenedor: por eso el grupo. Con `SHIELD_ENV=production` no arranca si un secreto es legible por otros.

## 3. Base y migraciones

```bash
docker compose build
docker compose up -d postgres
docker compose run --rm migrate
```

`migrate` crea el rol `shield_app` (sin BYPASSRLS), aplica el esquema con RLS forzada y los permisos.

## 4. PKI de agentes

```bash
mkdir -p offline-root && chmod 0700 offline-root
docker compose run --rm --user 0:0 \
  -e SHIELD_SECRETS_DIR=/work \
  -v "$PWD/secrets:/work" -v "$PWD/offline-root:/offline-root" \
  api pki init --export-root-dir /offline-root
sudo chown root:65532 secrets/agents_ca.pem && sudo chmod 0440 secrets/agents_ca.pem
```

Mové `offline-root/` a un medio externo y **borralo del servidor** (`shred -u offline-root/*`).

## 5. Usuarios iniciales

```bash
PW=$(mktemp -d -p /dev/shm) && chmod 0750 "$PW" && sudo chgrp 65532 "$PW"
( umask 027
  read -rs -p "Clave platform_admin: " P1; echo; printf '%s' "$P1" > "$PW/p1"
  read -rs -p "Clave owner: " P2; echo; printf '%s' "$P2" > "$PW/p2" )
sudo chgrp 65532 "$PW"/p1 "$PW"/p2
docker compose run --rm -v "$PW:/pw:ro" api bootstrap \
  --platform-admin-email admin@miempresa.com --platform-admin-password-file /pw/p1 \
  --tenant-name "Mi Empresa" --owner-email owner@miempresa.com --owner-password-file /pw/p2
shred -u "$PW"/p1 "$PW"/p2 && rmdir "$PW"
```

Los archivos quedan `0640` con grupo 65532 (el usuario de `shieldd` en el contenedor) y viven en memoria (`/dev/shm`) solo durante el comando.

## 6. Levantar todo

```bash
docker compose up -d
docker compose ps
curl -s https://app.<dominio>/api/v1/healthz
```

Todos los servicios tienen que figurar `healthy` o `running`. Después seguí con "Primer ingreso" e "Instalar el agente" de [`deploy-windows.md`](runbooks/deploy-windows.md#5-primer-ingreso): son iguales.

## Operación

| Tarea | Comando |
|---|---|
| Logs | `docker compose logs -f api worker caddy` |
| Backup manual | `docker compose exec pg-backup sh /backup/backup.sh now` |
| Backups guardados | volumen `pgbackups` (`docker compose exec pg-backup ls -lh /backups`) |
| Restaurar | [`runbooks/restore.md`](runbooks/restore.md) |
| Actualizar | `git pull && docker compose build && docker compose up -d` (corre `migrate` antes que la API) |
| Bajar sin perder datos | `docker compose down` (los volúmenes quedan) |
| Consola solo desde la oficina o VPN | `SHIELD_ADMIN_ALLOWED_CIDRS="190.0.2.0/24 10.8.0.0/16"` en `.env` y `docker compose up -d caddy` |

Copiá los backups fuera del servidor (por ejemplo con `rclone` a un bucket con versionado) y respaldá `deploy/secrets/` cifrado (ver [`runbooks/secrets.md`](runbooks/secrets.md)).
