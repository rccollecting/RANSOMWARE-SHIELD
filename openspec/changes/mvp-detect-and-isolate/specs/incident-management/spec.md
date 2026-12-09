# Delta for incident-management

## ADDED Requirements

### Requirement: Ciclo de vida del incidente [E1]

El sistema MUST crear un incidente cuando un host llega a High o Critical. Los estados MUST ser: abierto, contenido (E2), resuelto, falso positivo. Debe haber un solo incidente abierto por host; nuevas señales se agregan al existente.

#### Scenario: Apertura

- GIVEN un host sin incidente abierto
- WHEN su score llega a High
- THEN se crea un incidente abierto con señales y línea de tiempo

#### Scenario: Señal adicional

- GIVEN un host con incidente abierto
- WHEN llega otra señal
- THEN se agrega al mismo incidente y no se crea otro

#### Scenario: Incidente en sombra

- GIVEN un host en modo sombra que llega a Critical
- WHEN se crea el incidente
- THEN se marca "sombra" y muestra "habría aislado" sin acciones ejecutadas

### Requirement: Etiqueta `protegido` [E1] [Supuesto S3]

Un administrador MUST poder marcar un host como `protegido`. La etiqueta MUST viajar al agente por política. En E1 (modo sombra), la marca MUST aplicarse de inmediato tras re-autenticación TOTP de una persona y quedar auditada. En E2, marcar `protegido` reduce protección y MUST viajar al agente recién cuando el pedido de cambio sea aprobado por un segundo usuario (`product-security`, "Cuatro ojos"). Un host `protegido` MUST NOT aislarse automáticamente.

#### Scenario: Marcar activo [E1]

- GIVEN un controlador de dominio enrolado y un owner con TOTP vigente
- WHEN el owner lo marca `protegido`
- THEN el agente recibe la etiqueta en la política siguiente y la registra en auditoría, con el usuario que la pidió

#### Scenario: Marcar activo con cuatro ojos [E2]

- GIVEN un controlador de dominio enrolado y un owner con TOTP vigente
- WHEN el owner lo marca `protegido`
- THEN el pedido queda pendiente y el agente recibe la etiqueta solo después de que un approver distinto lo apruebe

#### Scenario: Etiqueta sin servidor

- GIVEN un host `protegido` con política cacheada y sin servidor
- WHEN llega a Critical
- THEN el agente no se aísla solo

### Requirement: Aprobación de aislamiento [E2] [Supuesto S3]

Para hosts `protegido`, el aislamiento MUST requerir aprobación humana. El incidente MUST mostrar el estado: pendiente, aprobado, denegado, vencido.

#### Scenario: Critical en protegido

- GIVEN un host `protegido` en modo respuesta
- WHEN llega a Critical
- THEN se aplica contención parcial y el incidente queda "pendiente de aprobación"

#### Scenario: Aprobación vence

- GIVEN una aprobación pendiente cuyo challenge expiró
- WHEN pasa el tiempo de vigencia
- THEN el estado es "vencido", el host sigue con contención parcial y se escala

### Requirement: Auditoría inmutable [E2]

Todo cambio de estado, aprobación, denegación, liberación, activación de kill switch y cambio de etiqueta MUST registrarse en un log solo de agregado, con actor y hora. Ningún usuario ni rol MUST poder editarlo o borrarlo.

#### Scenario: Intento de borrar auditoría

- GIVEN un administrador
- WHEN intenta modificar o borrar un registro de auditoría
- THEN la operación falla y el intento queda registrado

### Requirement: Clasificación manual [E1]

Un analista MUST poder marcar un incidente como resuelto o falso positivo con nota. Un falso positivo SHOULD ofrecer agregar el proceso a la allowlist.

#### Scenario: Marcar falso positivo

- GIVEN un incidente abierto
- WHEN el analista lo marca falso positivo
- THEN cambia de estado, se audita y se ofrece la allowlist
