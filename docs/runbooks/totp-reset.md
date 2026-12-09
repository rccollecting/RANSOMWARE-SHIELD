# Reset de TOTP

Cuándo usar este procedimiento: un usuario perdió su autenticador.

## Caso normal: otro owner del mismo tenant

1. El owner inicia sesión y pide un código TOTP nuevo (no puede ser el que usó al entrar).
2. Llama a `POST /api/v1/users/{id}/reset-totp` con `{"totp_code": "<código>"}`.
3. El sistema borra el TOTP del usuario, revoca sus sesiones y audita `user.totp_reset` con el owner que lo hizo.
4. En su próximo login, el usuario enrola un autenticador nuevo antes de ver cualquier dato.

Nadie puede resetearse a sí mismo.

## Caso excepcional: el único owner perdió el TOTP

Solo lo resuelve `platform_admin`, con verificación de identidad fuera de banda.

1. Verificá la identidad de la persona por un canal distinto al de la plataforma (por ejemplo, llamada a un número ya registrado del contrato). Anotá quién, cuándo y cómo se verificó.
2. En el servidor, con las variables de entorno de siempre y `SHIELD_DB_APP_PASSWORD_FILE`:

   ```
   shieldd user reset-totp --email dueño@cliente.example --identity-verified
   ```

   El comando se niega a correr sin `--identity-verified`.
3. Quedan dos huellas auditadas: `user.totp_reset` (con `via: platform_admin`) en la cadena del tenant y `platform.totp_reset` en la cadena de plataforma.
4. Avisá a la persona: en su próximo login tiene que enrolar un autenticador nuevo.

## Si el que perdió el TOTP es un `platform_admin`

El comando no aplica (no pertenece a un tenant). Un segundo operador de la plataforma, con acceso a la base como `shield_owner`, borra `totp_secret_enc` de ese usuario y deja constancia por escrito. Hasta tener dos `platform_admin`, guardá el acceso de emergencia a la base fuera del servidor.

## Después

- Revisá en la auditoría que el reset figure una sola vez y por quién.
- Si hubo sospecha de robo de credenciales, además cambiá la contraseña del usuario.
