# Reset de TOTP

Design §18.4. TOTP es obligatorio para todos los roles.

## Un usuario perdió su autenticador

1. Otro **owner** del mismo tenant entra a **Usuarios** y elige **Resetear TOTP** sobre esa cuenta (pide el TOTP del owner que actúa).
2. Verificá la identidad del usuario por un canal fuera de banda (llamada a un número conocido, en persona). Nunca por el mismo email que podría estar comprometido.
3. El usuario vuelve a ingresar: la consola le pide enrolar TOTP de nuevo antes de ver datos.

Todo queda en la auditoría con quién lo hizo.

## El único owner perdió su autenticador

1. El cliente contacta al proveedor por un canal conocido.
2. Un `platform_admin` verifica identidad fuera de banda (documento + llamada al contacto registrado en el contrato) y deja constancia escrita en el ticket.
3. Otro owner del mismo tenant resetea el TOTP desde la consola (Usuarios → Resetear TOTP, con su propio TOTP). **Pendiente**: el comando de servidor `shieldd user reset-totp` para el caso de un tenant sin otro owner todavía no existe; hasta entonces ese caso se escala al equipo de desarrollo. Recomendación: cada tenant con al menos dos owners.
4. Recomendación inmediata al cliente: dar de alta un segundo owner o approver.

## Cuenta bloqueada

Cinco fallos seguidos de contraseña o TOTP bloquean la cuenta 15 minutos (a propósito temporal, para que no sirva como DoS contra los owners durante un ataque). Otro owner puede desbloquearla antes desde **Usuarios**.
