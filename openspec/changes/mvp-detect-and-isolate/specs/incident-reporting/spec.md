# Delta for incident-reporting

## ADDED Requirements

### Requirement: Reporte base por plantilla [E2]

Ante un aislamiento, el sistema MUST generar y enviar un reporte por plantilla en <= 60 s, sin usar LLM, con host, tenant, hora, score, señales, acciones tomadas y estado.

#### Scenario: Reporte tras aislar

- GIVEN un host recién aislado
- WHEN pasan <= 60 s
- THEN los contactos del tenant recibieron el reporte con todos los campos

#### Scenario: Sin LLM configurado

- GIVEN un tenant sin narrativa
- WHEN se aísla un host
- THEN el reporte base se genera igual

### Requirement: Reporte ante contención parcial o aprobación pendiente [E2]

El sistema SHOULD generar el reporte base también cuando hay contención parcial y se espera aprobación, indicando que el host aún no está aislado.

#### Scenario: Esperando aprobación

- GIVEN contención parcial en un host `protegido`
- WHEN se genera el reporte
- THEN dice "pendiente de aprobación" y no "aislado"

### Requirement: Narrativa LLM opt-in [E2] [Supuesto S5]

La narrativa con LLM MUST estar apagada por defecto y activarse por tenant. Cuando esté activa, solo MUST enviarse metadatos sanitizados, sin contenido de archivos ni credenciales.

#### Scenario: Flag apagado

- GIVEN un tenant sin opt-in
- WHEN se genera un reporte
- THEN no sale ninguna solicitud al proveedor LLM

#### Scenario: Flag activo

- GIVEN un tenant con opt-in
- WHEN se arma el pedido al LLM
- THEN el contenido es solo metadatos sanitizados, verificable en una prueba

### Requirement: Falla del LLM no bloquea el reporte [E2]

Si el LLM falla o tarda, el reporte base MUST enviarse igual y la narrativa SHOULD omitirse o agregarse después.

#### Scenario: LLM caído

- GIVEN opt-in activo y proveedor inalcanzable
- WHEN se aísla un host
- THEN el reporte base llega en <= 60 s y se registra la falla de la narrativa

### Requirement: Persistencia y auditoría del reporte [E2]

Cada reporte MUST guardarse asociado al incidente y su envío MUST auditarse.

#### Scenario: Consulta posterior

- GIVEN un reporte enviado
- WHEN un analista abre el incidente
- THEN ve el reporte y la hora de envío
