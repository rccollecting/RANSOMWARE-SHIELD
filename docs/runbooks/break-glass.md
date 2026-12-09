# Break-glass (liberación offline de un host aislado)

**No aplica en la Entrega 1**: el agente E1 solo opera en modo sombra y nunca aísla un equipo, así que no hay nada que liberar.

En la Entrega 2 este runbook cubre (design §4.5):

- `shield-agent breakglass` como administrador local: muestra un challenge ligado a `host_id + isolation_id`.
- El código de respuesta se obtiene en la consola, o con el sobre de recuperación offline del tenant si el servidor no está disponible: HMAC-SHA256 del secreto de break-glass del host sobre el challenge, truncado a 10 dígitos.
- El uso queda en la auditoría local y se sube al reconectar.
- Remoción manual de los filtros WFP del proveedor de Ransomware Shield si el agente no responde (procedimiento con `netsh wfp`, sin `netsh advfirewall` automático).

El secreto de break-glass ya se entrega y guarda cifrado con DPAPI desde E1, para que los equipos enrolados hoy estén listos cuando llegue E2.
