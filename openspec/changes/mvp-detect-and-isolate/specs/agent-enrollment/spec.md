# Delta for agent-enrollment

## ADDED Requirements

### Requirement: Enrolamiento con token de un solo uso [E1]

El instalador MUST recibir la URL del servidor y un token de un solo uso. El token MUST ser válido para un único enrolamiento y MUST expirar.

#### Scenario: Enrolamiento exitoso

- GIVEN un token vigente de un tenant
- WHEN se instala el agente con la URL y el token
- THEN el host aparece en ese tenant y el token queda consumido

#### Scenario: Token reutilizado o vencido

- GIVEN un token ya usado o expirado
- WHEN otro equipo intenta enrolarse
- THEN el servidor lo rechaza y no se crea el host

### Requirement: Canal mTLS saliente [E1]

Toda comunicación agente a servidor MUST ser saliente y con mTLS. El servidor MUST rechazar certificados no emitidos, revocados o de otro tenant.

#### Scenario: Certificado revocado

- GIVEN un host con certificado revocado
- WHEN intenta conectarse
- THEN la conexión es rechazada y queda registrado el intento

### Requirement: Heartbeat [E1]

El agente MUST enviar heartbeat periódico con versión del agente, versión de política y estado de sensores. Si faltan heartbeats más allá del umbral, el servidor MUST marcar el host "sin contacto" y MUST generar una señal de posible sabotaje.

#### Scenario: Heartbeat perdido

- GIVEN un host que enviaba heartbeat
- WHEN pasan más heartbeats seguidos que el umbral sin recibirlo
- THEN el host se marca "sin contacto" y se registra la señal

### Requirement: Distribución de política [E1]

El servidor MUST entregar la política versionada a cada agente. El agente MUST reportar la versión aplicada.

#### Scenario: Nueva versión

- GIVEN un admin que publica la política v10
- WHEN el agente conectado la recibe
- THEN reporta v10 en el siguiente heartbeat

### Requirement: Persistencia ante reinicio [E1]

Identidad, política y cola de eventos MUST sobrevivir a reinicios del host o del servicio.

#### Scenario: Reinicio sin red

- GIVEN eventos encolados sin enviar y sin servidor
- WHEN el host reinicia
- THEN el agente arranca con su política cacheada y conserva la cola

### Requirement: Entrega de eventos tras reconexión [E1]

El agente MUST enviar los eventos acumulados offline al reconectar, en orden y sin duplicados visibles.

#### Scenario: Reconexión

- GIVEN 50 eventos encolados durante una caída
- WHEN vuelve la conexión
- THEN el servidor los recibe una sola vez cada uno

### Requirement: Desinstalación limpia [E1]

La desinstalación MUST eliminar servicio, canarios y filtros de red del proveedor propio, sin tocar reglas de terceros.

#### Scenario: Desinstalar

- GIVEN un host con agente y filtros propios
- WHEN se desinstala
- THEN no quedan servicio, canarios ni filtros del proveedor y las reglas de terceros siguen
