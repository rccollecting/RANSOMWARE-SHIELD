# Delta for tenant-management

## ADDED Requirements

### Requirement: Tenants, usuarios y roles [E1] [Supuesto S1]

El sistema MUST soportar múltiples tenants, cada uno con usuarios y roles. Debe haber al menos: administrador (gestiona todo), analista (opera incidentes) y lectura (solo ve).

#### Scenario: Alta de usuario

- GIVEN un administrador del tenant A
- WHEN crea un usuario con rol lectura
- THEN el usuario pertenece solo al tenant A y no puede modificar nada

#### Scenario: Acción sin permiso

- GIVEN un usuario con rol lectura
- WHEN intenta marcar un host como `protegido`
- THEN el sistema responde con prohibido y no cambia nada

### Requirement: Aislamiento de datos por RLS [E1]

Toda lectura y escritura de datos de tenant MUST estar restringida por Row-Level Security. Un tenant MUST NOT ver ni modificar datos de otro.

#### Scenario: Acceso cruzado por ID

- GIVEN un usuario del tenant A y un incidente del tenant B
- WHEN pide ese incidente por su identificador
- THEN recibe "no encontrado" sin revelar su existencia

#### Scenario: Consulta sin contexto de tenant

- GIVEN una consulta a la base sin contexto de tenant
- WHEN se ejecuta sobre cualquier tabla de datos de tenant
- THEN devuelve cero filas y no escribe

#### Scenario: Test RLS automatizado

- GIVEN datos de dos tenants
- WHEN se ejecuta la suite RLS con cada identidad
- THEN ningún tenant ve filas del otro

### Requirement: Atribución por credencial [E1]

Los eventos de un agente MUST atribuirse al tenant de su certificado, no a lo que diga el contenido del mensaje.

#### Scenario: Evento con tenant falso

- GIVEN un agente del tenant A
- WHEN envía un evento que declara pertenecer al tenant B
- THEN el servidor lo rechaza o lo registra en A, nunca en B, y deja registro del intento

### Requirement: Autenticación de usuarios [E1]

El acceso web MUST requerir autenticación. Las sesiones MUST expirar y poder revocarse.

#### Scenario: Usuario desactivado

- GIVEN un usuario con sesión abierta
- WHEN un administrador lo desactiva
- THEN su siguiente solicitud es rechazada

### Requirement: Contactos de aprobación por tenant [E2]

Cada tenant MUST poder definir un contacto primario y uno secundario para aprobaciones.

#### Scenario: Sin contacto secundario

- GIVEN un tenant con solo contacto primario
- WHEN el administrador activa auto-aislamiento
- THEN el sistema advierte que el escalamiento no tiene destino
