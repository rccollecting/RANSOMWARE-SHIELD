# Compromiso de la plataforma

Design §18.9. Premisa: el plano de control es un objetivo de alto valor. Este runbook entra en E1 como documento; el código de rotación y el simulacro completo, en E2. **Ensayalo en laboratorio antes del primer cliente pago.**

Señales de que puede haber compromiso:

- Alertas `policy_rejected_guardrail` o `policy_rejected_signature` en la consola (un agente rechazó una política firmada).
- Cambios de política, allowlist o `protegido` que nadie reconoce en la **Auditoría**.
- Indicador de cadena de auditoría roto.
- Accesos a la consola desde redes inesperadas o logins bloqueados en serie.

## 1. Contener (minutos)

1. **Restringir la consola** a una red de confianza: `SHIELD_ADMIN_ALLOWED_CIDRS` (Linux: `.env` + `docker compose up -d caddy`; Windows: `-AdminAllowedCidrs` y volver a correr el instalador).
2. **Cerrar sesiones y resetear credenciales**: deshabilitar los usuarios sospechosos, resetear TOTP y contraseñas desde otro owner.
3. En E2: **kill switch** del tenant afectado o global si se sospecha que el servidor puede ordenar aislamientos. En E1 no hace falta: el agente nunca aísla.
4. Preservar evidencia: copiar logs de `shieldd`, Caddy y Postgres, y un backup de la base, a un lugar fuera del servidor **antes** de cambiar nada más.

## 2. Evaluar el alcance

| Pregunta | Dónde mirar |
|---|---|
| ¿Qué políticas se publicaron y quién? | Auditoría (`policy.*`) y tabla `policies` |
| ¿Algún agente rechazó algo? | Alertas y auditoría local de cada agente (llega como `evt audit`) |
| ¿Se leyó la `master_key` o `secrets/`? | accesos al servidor, `docker inspect`, historial de shell |
| ¿Hay usuarios o tokens nuevos? | Usuarios, Tokens, Auditoría |

## 3. Erradicar según lo comprometido

| Comprometido | Respuesta |
|---|---|
| Solo una sesión o una cuenta | Paso 1 alcanza. Revisar y revertir cambios de política (publicar versión nueva con el cuerpo correcto). |
| Clave de firma de un tenant | **Re-enrolar** los agentes del tenant: instalador + token nuevo por GPO, Intune o a mano. Una rotación firmada con la clave vieja no sirve: el atacante también la tiene. |
| CA emisora de agentes | Emitir otra desde la raíz offline, sacar la vieja de `agents_ca.pem` de inmediato y re-enrolar. |
| CA raíz | Re-enrolar **toda** la flota con una PKI nueva. |
| `master_key` o el servidor completo | Reconstruir el servidor desde cero con un backup **limpio** (anterior al compromiso), secretos nuevos y PKI nueva; re-enrolar todo. |
| Hosts aislados por el atacante (E2) | Break-glass con el sobre de recuperación offline ([`break-glass.md`](break-glass.md)). |

## 4. Recuperar y aprender

- Rotar todos los secretos ([`secrets.md`](secrets.md)).
- Revisar la auditoría local de los agentes.
- Avisar a los clientes afectados según el contrato y la Ley 25.326.
- Post-mortem con línea de tiempo y acciones.
