# Secretos: rotación y backup cifrado

Cuándo usar este procedimiento: rotación programada (recomendado una vez al año), sospecha de que se filtró un secreto, salida de una persona con acceso al servidor, o armado del backup de `deploy/secrets/`.

Todos los secretos viven en archivos de `deploy/secrets/` (montados en `/run/secrets`, modo `0400`) y se leen con variables `*_FILE`. Nunca van en `.env` ni en variables de entorno: con `SHIELD_ENV=production` el servidor no arranca si los encuentra ahí.

## Antes de tocar nada

1. Hacé un backup cifrado de `deploy/secrets/` (sección "Backup cifrado con age" más abajo) y comprobá que se puede restaurar.
2. Avisá a quien opera la plataforma: durante unos minutos la API se reinicia. Los agentes siguen funcionando, mantienen su canal y reintentan solos.
3. Corré `shieldd doctor`. Si avisa `WARN` por la CA raíz, resolvelo primero (sección "CA raíz fuera del servidor").

## Rotar la master key

La master key cifra en reposo los secretos TOTP de los usuarios, las claves de firma de cada tenant y la clave de la CA emisora. Cada valor cifrado guarda la versión de la clave (`v1:...`, `v2:...`) y esa versión también está atada al cifrado, así que nadie puede cambiarle la etiqueta a un valor para que use otra clave.

El procedimiento no cambia certificados ni firmas: los agentes no notan nada.

1. Generá la clave nueva con el número de versión siguiente. Si la actual es `v1` (o un base64 suelto, que cuenta como `v1`), la nueva es `v2`:

   ```
   umask 077
   printf 'v2:%s\n' "$(openssl rand -base64 32)" > deploy/secrets/shield_master_key.new
   ```

2. Dejá las dos claves a la vista del servidor:
   - `SHIELD_MASTER_KEY_FILE` apunta a la clave nueva (`v2:...`).
   - `SHIELD_MASTER_KEY_PREVIOUS_FILE` apunta a la clave vieja. Solo existe durante la rotación.

   El servidor se niega a arrancar si la versión de la anterior no es menor que la de la actual.
3. Reiniciá la API. Desde acá los valores nuevos se cifran con `v2` y los viejos siguen abriéndose con `v1`.
4. Corré la rotación:

   ```
   shieldd secrets rotate-master
   ```

   Re-cifra los TOTP, las claves de firma de los tenants y los archivos de clave de la CA (`issuing.key.enc`). Trabaja por lotes, cada lote es una transacción, y el progreso queda en `master_key_rotations`. Si se corta, volvé a correrlo: retoma donde quedó y no repite lo ya hecho. Correrlo de nuevo cuando ya terminó no cambia nada y lo informa.
5. Verificá antes de retirar la clave vieja:
   - La auditoría tiene `master_key_rotation_started` y `master_key_rotation_completed` (sin material de claves en el detalle). Si hay `master_key_rotation_failed`, leé la etapa que indica, corregí la causa y repetí el paso 4.
   - Un usuario con TOTP puede iniciar sesión.
   - La web muestra los agentes conectados y con heartbeat reciente.
6. Retirá la clave vieja: sacá `SHIELD_MASTER_KEY_PREVIOUS_FILE`, reiniciá la API y destruí el archivo viejo (`shred -u`). Desde ese momento la clave vieja ya no descifra nada de lo que hay en la plataforma.
7. Reemplazá el archivo `shield_master_key` por el nuevo, hacé un backup nuevo de `deploy/secrets/` y eliminá los backups anteriores según la retención: siguen cifrados con la clave vieja.

Si el servidor no arranca por una versión mal puesta, no borres nada: revisá los dos archivos y sus prefijos `v<N>:`.

## CA raíz fuera del servidor

La CA raíz firma solo a la CA emisora y no hace falta en el día a día. No debe estar en el servidor.

- Instalación nueva: `shieldd pki init --root-export /ruta/al/medio/root-ca.key`. La ruta tiene que estar fuera de `SHIELD_SECRETS_DIR` (un pendrive o un disco que después se desconecta) y no puede existir. El comando escribe la clave raíz ahí y no la deja en el servidor. Sin `--root-export` el comando se niega a correr en producción.
- Guardá el medio en un lugar físico seguro, distinto al del backup de secretos. Si además lo querés cifrado: `age -r <clave pública> root-ca.key > root-ca.key.age` y borrá el original.
- Instalación existente que todavía tiene `root.key.enc` en `deploy/secrets/`: `shieldd doctor` y `/readyz` avisan (`WARN`, no falla). Copiá el archivo al medio externo, comprobá que se lee y borralo del servidor.

## Contraseñas de la base

Son dos roles: `shield_owner` (migraciones, secreto `POSTGRES_PASSWORD_FILE`) y `shield_app` (runtime, `SHIELD_DB_APP_PASSWORD_FILE`).

1. Generá la contraseña nueva y guardala en un archivo aparte con modo `0400`.
2. Cambiala en Postgres como `shield_owner`: `ALTER ROLE shield_app PASSWORD '...'` (o `shield_owner`).
3. Reemplazá el archivo en `deploy/secrets/` y reiniciá los servicios que lo usan (API, ingest, worker y `pg-backup`).
4. Para `shield_app` también podés dejar que lo haga `shieldd migrate`, que fija la contraseña del rol desde el archivo.
5. Comprobá `/readyz` y que el backup diario siga corriendo.

## Claves de API (feed, narrativa, push, copia externa)

Aplica a `ABUSECH_AUTH_KEY`, `ANTHROPIC_API_KEY`, las credenciales de FCM y APNs y las claves S3 de la copia externa.

1. Creá la clave nueva en el panel del proveedor sin revocar la vieja todavía.
2. Guardala en el archivo correspondiente de `deploy/secrets/` (`0400`) y reiniciá el servicio que la usa.
3. Comprobá que la función anda (por ejemplo, una descarga del feed o una notificación de prueba).
4. Recién entonces revocá la clave vieja en el proveedor.

## Contraseña de SMTP

1. Cambiá la contraseña de la cuenta de correo en el proveedor (o creá una contraseña de aplicación nueva).
2. Actualizá `SMTP_PASSWORD_FILE` y reiniciá el servicio que envía correo.
3. Mandá un correo de prueba y confirmá que llega. Después revocá la contraseña anterior.

## Backup cifrado con age

El backup de `deploy/secrets/` es tan crítico como el de la base: si se pierden la CA emisora y las claves de firma, hay que re-enrolar todos los agentes. Tiene que estar cifrado y fuera del servidor. La clave privada de `age` nunca se guarda en el servidor.

1. Una sola vez, en una máquina de confianza que NO sea el servidor:

   ```
   age-keygen -o shield-backup.agekey
   ```

   Guardá `shield-backup.agekey` fuera de línea (gestor de contraseñas o medio físico, con una copia en otro lugar). Copiá al servidor solo la clave pública, la línea `age1...`.
2. En el servidor, cada vez que cambie algo en `deploy/secrets/` y como mínimo después de cada rotación:

   ```
   tar -C deploy -cf - secrets | age -r age1... > secrets-$(date +%F).tar.age
   ```

3. Copiá el `.tar.age` fuera del servidor (otro equipo o almacenamiento externo). No incluyas la CA raíz: va por separado, en su medio.
4. Probá la restauración al menos una vez por trimestre, en una máquina de prueba: `age -d -i shield-backup.agekey secrets-AAAA-MM-DD.tar.age | tar -x`.
5. Ante la salida de una persona que conocía la clave privada de `age`, generá un par nuevo y rehacé los backups.

## Si se perdió un secreto

- Master key perdida y sin backup: los TOTP y las claves de firma no se pueden descifrar. Hay que resetear el TOTP de todos los usuarios (ver `totp-reset.md`) y volver a enrolar los agentes.
- CA raíz perdida: se puede seguir operando con la CA emisora actual, pero no se puede emitir una emisora nueva sin re-enrolar la flota.
- Sospecha de que un secreto se filtró: rotalo ya con la sección que corresponde y revisá la auditoría de ese período.
