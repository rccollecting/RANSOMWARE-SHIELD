# Delta for threat-intel-feed

## ADDED Requirements

### Requirement: Descarga diaria desde abuse.ch [E2]

El servidor MUST descargar a diario los hashes de ransomware de abuse.ch y publicar una versión nueva si hubo cambios. Si hace falta una clave de acceso, MUST leerse de configuración.

#### Scenario: Descarga exitosa

- GIVEN el servidor con acceso al feed
- WHEN corre la tarea diaria
- THEN se registra una nueva versión con cantidad de hashes y hora

### Requirement: Distribución versionada [E2]

Los agentes conectados MUST recibir cada versión nueva en <= 24 h. El agente MUST reportar la versión aplicada.

#### Scenario: Hash nuevo publicado

- GIVEN un hash publicado en el feed
- WHEN pasan <= 24 h
- THEN todos los agentes conectados lo tienen y reportan la nueva versión

#### Scenario: Agente desconectado

- GIVEN un agente sin conexión durante la publicación
- WHEN se reconecta
- THEN recibe la versión vigente

### Requirement: Coincidencia de hash como señal [E2]

Cuando un proceso se ejecuta y su hash está en el feed, el agente MUST sumar una señal al score, evaluada localmente sin consultar la nube. La señal sola MUST NOT llevar el score a Critical.

#### Scenario: Ejecución de hash conocido

- GIVEN un hash presente en el feed local
- WHEN se ejecuta ese binario
- THEN se suma una señal de feed al score y el incidente la lista

#### Scenario: Hash allowlisted

- GIVEN un hash del feed que también está en la allowlist del tenant
- WHEN se ejecuta
- THEN no se suma señal

### Requirement: Falla del feed [E2]

Si la descarga falla (red, clave inválida, servicio caído), el servidor MUST conservar la última versión, reintentar y registrar el fallo visible en la consola. Los agentes MUST seguir con la última versión recibida.

#### Scenario: Descarga fallida

- GIVEN un fallo de descarga
- WHEN corre la tarea
- THEN no cambia la versión publicada, se audita el fallo y los agentes siguen operando

### Requirement: Feed inválido [E2]

Un feed vacío, corrupto o con formato inesperado MUST rechazarse sin reemplazar la versión vigente.

#### Scenario: Feed vacío

- GIVEN una descarga con 0 hashes cuando antes había miles
- WHEN se valida
- THEN se rechaza y se conserva la versión anterior
