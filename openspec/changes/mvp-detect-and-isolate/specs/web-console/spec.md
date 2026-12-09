# Delta for web-console

## ADDED Requirements

### Requirement: Vista de hosts [E1]

La consola MUST listar los hosts del tenant con score, nivel, estado de conexión, último heartbeat, modo (sombra o respuesta) y etiqueta `protegido`.

#### Scenario: Host sin contacto

- GIVEN un host que perdió heartbeat
- WHEN el usuario abre la lista
- THEN el host aparece "sin contacto" con la hora del último heartbeat

### Requirement: Vista de incidentes [E1]

La consola MUST listar incidentes y mostrar el detalle con línea de tiempo, señales y la acción real o la que "habría" ejecutado en sombra.

#### Scenario: Detalle en sombra

- GIVEN un incidente en sombra
- WHEN el usuario lo abre
- THEN ve las señales, el score y "habría aislado"

### Requirement: Latencia de visualización [E1]

Un evento recibido por el servidor MUST ser visible en la consola en <= 10 s.

#### Scenario: Evento nuevo

- GIVEN un usuario con la lista de incidentes abierta
- WHEN el agente envía un evento
- THEN aparece en pantalla en <= 10 s sin recargar

### Requirement: Conexión en vivo perdida [E1]

Si la consola pierde la actualización en vivo, MUST indicarlo y reintentar.

#### Scenario: Corte

- GIVEN la consola abierta
- WHEN se corta la conexión con el servidor
- THEN muestra "datos desactualizados" y reintenta hasta recuperar

### Requirement: Gestión de `protegido` [E1]

Los administradores MUST poder marcar y desmarcar `protegido` desde la consola. Otros roles MUST NOT.

#### Scenario: Rol sin permiso

- GIVEN un usuario de lectura
- WHEN abre un host
- THEN no ve el control para editar la etiqueta

### Requirement: Controles de respuesta [E2]

La consola MUST permitir ver auditoría, liberar un host aislado (orden firmada) y operar el kill switch global, por tenant y por host, según rol.

#### Scenario: Liberar host

- GIVEN un host aislado y un administrador
- WHEN pide liberarlo y confirma
- THEN se emite una orden firmada, se audita y el host se libera al recibirla

#### Scenario: Kill switch activado

- GIVEN un administrador del tenant
- WHEN activa el kill switch del tenant
- THEN la consola muestra qué hosts ya volvieron a sombra y cuáles siguen pendientes

### Requirement: Idioma [E1]

La interfaz MUST estar en español.

#### Scenario: Textos

- GIVEN cualquier pantalla del MVP
- WHEN se revisa
- THEN todos los textos visibles están en español
