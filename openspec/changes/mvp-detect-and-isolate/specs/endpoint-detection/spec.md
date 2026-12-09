# Delta for endpoint-detection

## ADDED Requirements

### Requirement: Canarios [E1]

El agente MUST colocar archivos canario en ubicaciones monitoreadas y MUST emitir una señal cuando un proceso fuera de la allowlist los escribe, renombra o borra. La señal MUST generarse en <= 2 s (p95) desde la primera operación.

#### Scenario: Simulador de cifrado toca un canario

- GIVEN un agente con canarios desplegados y el simulador de cifrado fuera de la allowlist
- WHEN el simulador escribe sobre un canario
- THEN el agente emite la señal de canario en <= 2 s (p95) en el 100% de las corridas de laboratorio

#### Scenario: Proceso allowlisted toca un canario

- GIVEN un proceso presente en la allowlist vigente
- WHEN modifica un canario
- THEN no se emite señal de canario

#### Scenario: Canario borrado o reemplazado

- GIVEN un canario desplegado
- WHEN un proceso no allowlisted lo borra o lo renombra
- THEN se emite la señal y el agente vuelve a desplegar el canario

### Requirement: Canarios fuera de carpetas sincronizadas con la nube [E1]

El agente MUST NOT colocar canarios dentro de carpetas sincronizadas con servicios en la nube (OneDrive, Google Drive, Dropbox). MUST detectarlas, omitirlas, usar una ubicación alternativa no sincronizada y reportar las ubicaciones omitidas. Si una carpeta pasa a sincronizarse después, el agente MUST retirar su canario sin emitir señal.

#### Scenario: Documentos redirigido a OneDrive

- GIVEN un perfil con Documentos y Escritorio dentro de OneDrive
- WHEN el agente despliega canarios
- THEN no coloca ninguno ahí, coloca uno en la raíz del perfil y reporta las ubicaciones omitidas

#### Scenario: Sincronización activada después

- GIVEN un canario ya desplegado en Documentos
- WHEN el usuario empieza a sincronizar esa carpeta con Dropbox
- THEN en el siguiente escaneo el agente retira el canario sin emitir señal y reporta el cambio

### Requirement: Telemetría de actividad de archivos [E1]

El agente MUST observar actividad de archivos por proceso (renombrados masivos, cambios de extensión, escrituras de alto volumen) y MUST emitir señales de comportamiento tipo ransomware.

#### Scenario: Renombrado masivo

- GIVEN un proceso no allowlisted
- WHEN renombra archivos de usuario a gran escala con extensión nueva dentro de la ventana definida por la política
- THEN se emite una señal de comportamiento con el proceso y el volumen

### Requirement: Señales de sabotaje [E1]

El agente MUST emitir una señal cuando se borran copias de sombra (VSS), se deshabilita la recuperación de arranque (bcdedit) o se detienen servicios de backup.

#### Scenario: Borrado de copias de sombra

- GIVEN un agente activo
- WHEN un proceso ejecuta el borrado de todas las copias de sombra
- THEN se emite una señal de sabotaje de severidad alta

#### Scenario: Parada de servicio de backup por administración legítima

- GIVEN el proceso de mantenimiento en la allowlist
- WHEN detiene un servicio de backup
- THEN no se emite señal

### Requirement: Defender como señal [E1] [Supuesto S6]

El agente SHOULD consumir las detecciones de Windows Defender como señal adicional. Si Defender no está presente, el agente MUST seguir funcionando con el resto de sensores.

#### Scenario: Defender detecta una amenaza

- GIVEN Defender activo en el host
- WHEN Defender registra una detección de malware
- THEN el agente emite una señal con la amenaza y el proceso asociado

#### Scenario: Host sin Defender

- GIVEN un host donde Defender está ausente o desactivado
- WHEN el agente arranca
- THEN opera con canarios, telemetría y sabotaje, y reporta "Defender no disponible"

### Requirement: Detección sin nube ni LLM [E1]

La detección MUST funcionar sin conectividad y MUST NOT depender de la nube ni de un LLM.

#### Scenario: Sin red

- GIVEN un host sin conexión al servidor ni a internet
- WHEN el simulador toca un canario
- THEN la señal se genera localmente y se encola para enviarse al reconectar

### Requirement: Consumo de recursos [E1]

El agente MUST consumir en promedio < 2% de CPU y < 150 MB de RAM.

#### Scenario: Medición en laboratorio

- GIVEN un host de prueba con carga normal de oficina durante 1 h
- WHEN se mide el proceso del agente
- THEN el CPU promedio es < 2% y la RAM es < 150 MB

### Requirement: Falla de un sensor [E1]

Si un sensor deja de funcionar (por ejemplo, la sesión de eventos es cortada), el agente MUST reportarlo al servidor y MUST emitir una señal de posible sabotaje.

#### Scenario: Sesión de telemetría cortada

- GIVEN un agente activo
- WHEN un proceso termina la sesión de telemetría del agente
- THEN el agente intenta reiniciarla y emite señal de sabotaje al agente
