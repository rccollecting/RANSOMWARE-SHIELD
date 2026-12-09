# Delta for mobile-approval

## ADDED Requirements

### Requirement: Push de solicitud de aprobación [E2]

Cuando un incidente requiera aprobación, el sistema MUST enviar una notificación push al contacto primario del tenant con host, score y señales.

#### Scenario: Critical en protegido

- GIVEN un incidente pendiente de aprobación
- WHEN se crea
- THEN el contacto primario recibe el push con host, score y señales

### Requirement: Challenge firmado y biometría [E2]

Cada solicitud MUST llevar un challenge único con vencimiento. La respuesta MUST firmarse con la clave del dispositivo, desbloqueada por biometría. El servidor MUST rechazar respuestas con challenge repetido, vencido, de otro incidente, de otro tenant o de un dispositivo no registrado.

#### Scenario: Aprobación válida

- GIVEN un challenge vigente y un dispositivo registrado
- WHEN el contacto aprueba con biometría
- THEN el servidor emite la orden de aislamiento firmada y audita al aprobador

#### Scenario: Challenge repetido

- GIVEN un challenge ya consumido
- WHEN llega otra respuesta con la misma firma
- THEN se rechaza y se audita el intento

#### Scenario: Challenge vencido

- GIVEN un challenge fuera de vigencia
- WHEN el contacto responde
- THEN se rechaza, el estado es "vencido" y se escala

#### Scenario: Biometría fallida

- GIVEN una solicitud vigente
- WHEN la biometría falla
- THEN no se firma nada y la solicitud sigue pendiente

### Requirement: Escalamiento sin timeout destructivo [E2] [Supuesto S4]

Un High (70 a 89) sin aprobar tras N min (por defecto 10, configurable) MUST escalar al contacto secundario. El sistema MUST NOT aislar solo por vencimiento del plazo.

#### Scenario: Escalamiento a los 10 min

- GIVEN un High sin respuesta del primario
- WHEN pasan 10 min
- THEN se notifica al secundario y el host no se aísla

#### Scenario: Nadie responde

- GIVEN que tampoco responde el secundario
- WHEN vence el segundo plazo
- THEN el incidente queda "sin respuesta", se repite la alerta y la consola lo destaca

### Requirement: Fallas de entrega [E2]

Un push no entregado MUST tratarse como no respondido y MUST verse en la consola.

#### Scenario: Push rechazado

- GIVEN un dispositivo sin push disponible
- WHEN falla el envío
- THEN el incidente muestra "push no entregado" y el escalamiento sigue su curso

### Requirement: Registro y revocación de dispositivos [E2]

Un administrador MUST poder registrar y revocar dispositivos. Un dispositivo revocado MUST NOT poder aprobar.

#### Scenario: Teléfono perdido

- GIVEN un dispositivo revocado
- WHEN envía una aprobación firmada con su clave
- THEN el servidor la rechaza

### Requirement: Agente sin conexión al aprobar [E2]

Si el agente del host no está conectado, la aprobación MUST quedar visible como "pendiente de entrega" y MUST entregarse al reconectar si sigue vigente.

#### Scenario: Aprobado sin conexión

- GIVEN una aprobación válida y un agente desconectado
- WHEN el agente se reconecta dentro de la vigencia
- THEN recibe la orden y aísla
