# Delta for host-isolation

## ADDED Requirements

### Requirement: Auto-aislamiento apagado por defecto [E2] [Supuesto S3]

El auto-aislamiento MUST estar apagado por defecto. Un host `protegido` MUST NOT aislarse solo, ni con el auto-aislamiento activo.

#### Scenario: Protegido con auto-aislamiento activo

- GIVEN un host `protegido` y auto-aislamiento activo en el tenant
- WHEN llega a Critical
- THEN aplica contención parcial y espera aprobación humana

#### Scenario: No protegido con auto-aislamiento activo

- GIVEN un host no `protegido` en modo respuesta con auto-aislamiento activo
- WHEN llega a Critical
- THEN aplica contención parcial y luego aislamiento sin esperar aprobación

### Requirement: Contención parcial [E2] [Supuesto S3]

En Critical, el agente MUST terminar el proceso sospechoso y MUST cortar el SMB saliente del host antes de cualquier aislamiento total.

#### Scenario: Corte inmediato

- GIVEN un Critical en modo respuesta
- WHEN el agente actúa
- THEN el proceso termina y el SMB saliente queda bloqueado, con la red restante intacta

### Requirement: Aislamiento solo con evidencia local [E2]

El agente MUST ejecutar `isolate` y la contención parcial ordenados por el servidor SOLO si su propio score local alcanzó Medium (>= 40) en las últimas 24 h. El umbral y la ventana MUST ir embebidos en el binario y MUST NOT ser configurables por política. Sin evidencia local, el agente MUST rechazar la orden, registrarla en su auditoría local y reportarla. El aislamiento preventivo manual de un host sin evidencia queda fuera del MVP (se usa el firewall del cliente). El auto-aislamiento por score local propio no queda alcanzado por esta regla.

#### Scenario: Servidor comprometido ordena aislar un host sano

- GIVEN un host sin score local >= 40 en 24 h
- WHEN llega un `isolate` con firma válida del tenant
- THEN el agente lo rechaza, no toca la red y reporta `isolate_without_local_evidence`

#### Scenario: Analista aísla un host con evidencia

- GIVEN un host cuyo score local llegó a 45 hace 3 h
- WHEN llega un `isolate` firmado y vigente
- THEN el agente lo ejecuta

#### Scenario: Evidencia vencida

- GIVEN un host cuyo último score >= 40 fue hace 25 h
- WHEN llega un `isolate` firmado
- THEN el agente lo rechaza

### Requirement: Tiempo de aislamiento [E2]

Desde la primera escritura a un canario, el aislamiento efectivo MUST lograrse en <= 5 s (p95), también sin conexión con el servidor.

#### Scenario: Sin servidor

- GIVEN un host aislable sin conexión al servidor
- WHEN el simulador escribe un canario
- THEN el host queda aislado en <= 5 s (p95)

### Requirement: Aislamiento persistente con canal de consola [E2]

El aislamiento MUST sobrevivir a reinicio del host y a la terminación del agente. El host aislado MUST mantener abierto solo el canal hacia las IPs del servidor resueltas antes de aislar.

#### Scenario: Kill del agente

- GIVEN un host aislado
- WHEN se termina el proceso del agente
- THEN los filtros siguen activos y el servicio se reinicia

#### Scenario: Reinicio del host

- GIVEN un host aislado
- WHEN reinicia
- THEN arranca aislado y conserva el canal al servidor

### Requirement: Liberación firmada y break-glass [E2]

La liberación MUST requerir una orden firmada por el servidor, vigente, de ese host y de ese tenant, o un código break-glass offline. Órdenes inválidas, vencidas, repetidas o de otro host MUST rechazarse.

#### Scenario: Orden repetida

- GIVEN una orden de liberación ya usada
- WHEN se reenvía al agente
- THEN se rechaza y se audita

#### Scenario: Break-glass offline

- GIVEN un host aislado sin red y un código válido
- WHEN el operador lo ingresa localmente
- THEN el host se libera y el evento se reporta al reconectar

### Requirement: Kill switch [E2]

Debe haber kill switch global, por tenant y por host. Al activarse, los agentes MUST volver a modo sombra en <= 60 s y MUST NOT liberar hosts ya aislados.

#### Scenario: Kill switch con host aislado

- GIVEN un host aislado
- WHEN se activa el kill switch
- THEN pasa a sombra para nuevas decisiones y sigue aislado hasta orden firmada o break-glass

#### Scenario: Agente sin conexión durante el kill switch

- GIVEN un agente desconectado al activarse
- WHEN se reconecta
- THEN aplica el kill switch al recibirlo

### Requirement: Resistencia a manipulación [E2]

Un watchdog MUST reiniciar el servicio terminado. La desinstalación MUST eliminar solo filtros del proveedor propio.

#### Scenario: Servicio terminado

- GIVEN un agente en ejecución
- WHEN se termina el servicio
- THEN el watchdog lo reinicia y el servidor registra el corte de heartbeat
