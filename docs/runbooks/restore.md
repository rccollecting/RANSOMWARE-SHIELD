# Restaurar la base desde un backup

Los backups son `pg_dump -Fc` diarios (RPO de 24 h en el MVP). Restaurar reemplaza la base completa: lo que haya pasado después del backup se pierde (incidentes, señales, cambios de política).

Antes de empezar:

- Elegí el backup (el más reciente que sepas sano).
- Si la base actual todavía arranca, hacé un backup de ella primero, por si el restore sale mal.
- Avisá a los usuarios de la consola: la API queda caída unos minutos. Los agentes siguen protegiendo con su última política y guardan sus eventos en el outbox: los reenvían solos al volver el servidor.

## Windows Server

```powershell
Get-ChildItem C:\ProgramData\RansomwareShieldServer\backups | Sort-Object LastWriteTime -Descending | Select-Object -First 5
cd "C:\Program Files\RansomwareShieldServer"   # o deploy\windows del repo
.\Restore-ControlPlane.ps1 -BackupFile C:\ProgramData\RansomwareShieldServer\backups\shield-AAAAMMDD-HHMMSS.dump
```

El script detiene `ShieldCaddy` y `ShieldControlPlane`, recrea la base, aplica el dump, corre `shieldd migrate` y vuelve a levantar los servicios.

## Linux (docker compose)

```bash
cd deploy
docker compose exec pg-backup ls -lh /backups
docker compose stop api worker caddy
docker compose exec postgres sh -c 'dropdb -U "$POSTGRES_USER" --force shield && createdb -U "$POSTGRES_USER" shield'
docker compose exec pg-backup sh -c 'pg_restore -d shield --no-owner --exit-on-error /backups/shield-AAAAMMDD-HHMMSS.dump'
docker compose run --rm migrate
docker compose up -d
```

## Verificación (spec: "tenants, hosts e incidentes vuelven")

1. `healthz` responde `ok`.
2. En la consola: los tenants, hosts e incidentes del momento del backup están.
3. En **Auditoría**, el indicador de cadena íntegra está en verde.
4. Los hosts vuelven a figurar en línea en el siguiente heartbeat (15 s).

## Ensayo

El restore tiene que estar **probado** (spec `control-plane-deployment`). Ensayalo una vez por trimestre contra un servidor de prueba y anotá fecha y resultado.
