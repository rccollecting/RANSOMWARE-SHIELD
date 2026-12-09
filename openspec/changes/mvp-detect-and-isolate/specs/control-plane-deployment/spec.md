# Delta for control-plane-deployment

Requisito del product owner (2026-12-09): "Todo el portal va a correr en Windows, no quiero nada en Linux." El despliegue de REFERENCIA es nativo en Windows Server 2022 o 2025, sin Linux, WSL2 ni contenedores (design §19). El `docker compose` sobre Linux (PR 1.34) queda como despliegue ALTERNATIVO para otros clientes: lo cubre solo el requisito "Despliegue alternativo con docker compose". Los dominios son configuración (`SHIELD_APP_DOMAIN`, `SHIELD_AGENTS_DOMAIN`); el repositorio solo usa `example.com`.

## ADDED Requirements

### Requirement: Instalación nativa en Windows Server [E1] [Supuesto S1]

El plano de control (`shieldd api`, `ingest` y `worker`, PostgreSQL, NATS JetStream, Caddy y la consola web) MUST instalarse en un Windows Server 2022 o 2025 limpio con el instalador PowerShell, en < 30 min siguiendo la guía, sin Linux, WSL2, contenedores ni runtime de Node.js. El instalador MUST ser idempotente, MUST verificar versión y SHA-256 de cada binario contra un manifiesto fijado en el repositorio ANTES de cambiar nada, y MUST ofrecer un modo de validación que no modifica el sistema.

#### Scenario: Instalación limpia

- GIVEN un Windows Server 2025 limpio, con los dos dominios apuntando a su IP pública
- WHEN un administrador ejecuta el instalador con los dominios y la ruta de un medio extraíble
- THEN en < 30 min los servicios quedan en ejecución, el chequeo del despliegue da sano, la CA raíz queda exportada al medio y fuera del servidor, y existen el primer tenant y su owner

#### Scenario: Reejecución

- GIVEN una instalación sana
- WHEN se ejecuta otra vez el instalador con los mismos parámetros
- THEN no duplica servicios, cuentas, reglas ni tareas y termina sano

#### Scenario: Binario alterado

- GIVEN un binario descargado cuyo SHA-256 no coincide con el manifiesto
- WHEN corre el instalador
- THEN aborta antes de crear servicios, cuentas, ACLs o reglas y nombra el archivo

#### Scenario: Modo validación

- GIVEN un servidor sin instalar
- WHEN se ejecuta el instalador en modo validación
- THEN informa prerrequisitos, puertos ocupados, variables faltantes y el plan de cambios, sin crear ni modificar nada

#### Scenario: Puerto ocupado

- GIVEN otro proceso escuchando en TCP 443
- WHEN corre el instalador
- THEN aborta en la validación y nombra el puerto y el proceso

### Requirement: Servicios de Windows con cuenta propia y recuperación [E1]

Cada proceso del plano de control MUST correr como servicio de Windows con inicio automático, con su propia cuenta virtual (`NT SERVICE\<servicio>`), sin inicio de sesión interactivo y con la lista mínima de privilegios. El SCM MUST reiniciar un servicio que termina con error, también si sale con código distinto de cero sin romperse. `shieldd` MUST registrar en el Event Log de Windows y MUST NOT escribir valores secretos.

#### Scenario: Proceso terminado

- GIVEN `shield-api` en ejecución
- WHEN su proceso se mata
- THEN el SCM lo reinicia en <= 60 s, el chequeo de salud vuelve a sano y el Event Log registra la caída

#### Scenario: Reinicio del servidor

- GIVEN datos cargados
- WHEN se reinicia Windows (por ejemplo, por Windows Update)
- THEN todos los servicios vuelven solos y los datos siguen presentes

#### Scenario: Servicio caído

- GIVEN un servicio detenido
- WHEN se consulta el chequeo del despliegue
- THEN lo marca no sano, lo nombra y termina con código distinto de cero

#### Scenario: Variable obligatoria faltante

- GIVEN el archivo de configuración de `shield-ingest` sin `SHIELD_NATS_URL`
- WHEN arranca el servicio
- THEN no arranca, el Event Log nombra la variable y el modo validación del instalador también la nombra

### Requirement: TLS en el proxy [E1]

Todo acceso externo MUST pasar por Caddy con TLS. Caddy MUST ser el único proceso que escucha fuera de loopback, y solo en TCP 80 y 443. El tráfico HTTP plano MUST NOT servir contenido. La API de administración de Caddy MUST estar apagada.

#### Scenario: HTTP plano

- GIVEN el despliegue activo
- WHEN llega una solicitud HTTP sin TLS a cualquiera de los dos dominios
- THEN se redirige a HTTPS sin servir contenido

#### Scenario: Superficie expuesta

- GIVEN el despliegue activo
- WHEN se listan los puertos TCP en escucha
- THEN fuera de 127.0.0.1 y ::1 solo aparece Caddy en 80 y 443

### Requirement: PostgreSQL y NATS no alcanzables desde la red [E1]

PostgreSQL MUST escuchar solo en loopback, con `scram-sha-256` y `pg_hba` limitado a loopback. NATS (cliente, monitoreo y WebSocket) MUST escuchar solo en loopback: los agentes llegan por Caddy. El firewall de Windows MUST bloquear esos puertos desde la red aunque la configuración del servicio cambie.

#### Scenario: Conexión desde la red

- GIVEN el despliegue activo
- WHEN otro equipo, o el propio servidor por su IP no loopback, intenta conectar a 5432, 4222, 8222 u 8443
- THEN la conexión falla

#### Scenario: Configuración ampliada por error

- GIVEN alguien cambia `listen_addresses` de PostgreSQL a `'*'` y reinicia el servicio
- WHEN corre el chequeo del despliegue
- THEN lo marca no sano nombrando el parámetro, y el firewall sigue bloqueando 5432 desde la red

### Requirement: Secretos del host con ACL restrictivas [E1]

Los secretos MUST vivir como archivos en `C:\ProgramData\Shield\secrets`, con herencia deshabilitada, dueño SYSTEM o Administrators, control total solo para SYSTEM y Administrators (instalación y rotación) y lectura solo para las cuentas de servicio que usan cada archivo. Las cuentas MUST identificarse por SID, nunca por nombre localizado. Con `SHIELD_ENV=production`, `shieldd` MUST NOT arrancar si un archivo secreto que usa hereda permisos, tiene otro dueño o da acceso a otra cuenta, y MUST nombrar el archivo. El chequeo del despliegue MUST detectar la deriva en todos los archivos contra el manifiesto de ACL.

#### Scenario: Archivo legible por Users

- GIVEN `master_key` con lectura para `BUILTIN\Users`
- WHEN arranca `shield-api`
- THEN no arranca y el Event Log nombra el archivo

#### Scenario: Herencia activada

- GIVEN `db_app_password` con la herencia de `C:\ProgramData` activada
- WHEN arranca `shield-worker`
- THEN no arranca y nombra el archivo

#### Scenario: Cuenta de servicio ajena

- GIVEN el proceso de `shield-ingest`
- WHEN intenta leer `master_key`
- THEN Windows niega el acceso porque esa cuenta no está en la ACL

#### Scenario: Deriva detectada

- GIVEN un administrador que da lectura a `Everyone` sobre un archivo secreto que ningún servicio está usando
- WHEN corre el chequeo del despliegue
- THEN lo marca no sano y nombra el archivo y la cuenta

### Requirement: Secretos fuera del repositorio [E1]

Los ejemplos de configuración MUST contener solo marcadores y dominios `example.com`. Credenciales reales y dominios reales de clientes MUST NOT estar en el repositorio.

#### Scenario: Revisión

- GIVEN el repositorio
- WHEN se buscan credenciales reales o dominios de clientes
- THEN no hay ninguno y los ejemplos solo tienen marcadores

### Requirement: Persistencia y backup [E1]

Los datos MUST sobrevivir a reinicios de servicios y del servidor. Una tarea programada MUST correr `pg_dump -Fc` a diario, con retención de 14 días, y MUST cifrar con `age` el dump y el directorio de secretos (con configuración y PKI pública) para una clave pública cuya clave privada queda fuera del servidor. El dump MUST NOT quedar en disco sin cifrar. Una falla del backup MUST verse en el Event Log y en el chequeo del despliegue. El restore MUST estar documentado y probado.

#### Scenario: Backup diario

- GIVEN la tarea programada activa
- WHEN se cumple el horario
- THEN quedan un dump y un archivo de secretos cifrados con `age`, que no se pueden leer sin la clave privada

#### Scenario: Retención

- GIVEN backups con más de 14 días
- WHEN corre la tarea
- THEN se borran y quedan los de los últimos 14 días

#### Scenario: Falla del backup

- GIVEN PostgreSQL detenido
- WHEN corre la tarea
- THEN no queda un `.age` parcial, el Event Log registra el error y, pasadas 26 h sin backup correcto, el chequeo del despliegue lo marca no sano

#### Scenario: Restore

- GIVEN un backup reciente, la clave privada en un medio externo y un Windows Server limpio
- WHEN se sigue el restore documentado
- THEN tenants, hosts e incidentes vuelven y los agentes reconectan sin re-enrolarse

### Requirement: Bus no disponible [E1]

Si el bus de mensajes no está disponible, la API MUST responder con error transitorio y los agentes MUST reintentar sin perder eventos.

#### Scenario: Caída del bus

- GIVEN el servicio `shield-nats` detenido
- WHEN un agente envía eventos
- THEN recibe error transitorio, conserva su cola y reenvía al volver el bus

### Requirement: Endurecimiento del host [E1]

El instalador MUST dejar el firewall de Windows con entrada permitida solo TCP 80 y 443 hacia Caddy, y salida bloqueada (salvo loopback) para los servicios que no la necesitan. RDP y WinRM, si el operador los usa, MUST quedar restringidos a las redes de administración que él decide; el instalador MUST NOT habilitarlos. Microsoft Defender MUST quedar activo y el producto MUST NOT crear exclusiones. La política de auditoría MUST registrar alta y cambios de servicios, cambios de reglas de firewall y accesos y cambios de permisos sobre los archivos secretos. BitLocker en el volumen de datos SHOULD estar activo y la política de Windows Update MUST estar documentada. El chequeo del despliegue MUST informar cada punto.

#### Scenario: Regla de entrada extra

- GIVEN una regla que permite TCP 3389 desde cualquier dirección
- WHEN corre el chequeo del despliegue
- THEN la informa como riesgo con el nombre de la regla

#### Scenario: Exclusión de Defender

- GIVEN una exclusión de Defender que cubre `C:\ProgramData\Shield` o un binario del producto
- WHEN corre el chequeo del despliegue
- THEN lo marca no sano

#### Scenario: Salida bloqueada

- GIVEN el despliegue activo
- WHEN el proceso de `shield-api` intenta conectarse a una IP de Internet
- THEN el firewall lo bloquea; solo `shield-worker` y Caddy tienen salida

#### Scenario: Cambio auditado

- GIVEN la política de auditoría aplicada
- WHEN un administrador crea un servicio o cambia la ACL de un archivo secreto
- THEN queda un evento en el registro de Seguridad

### Requirement: Consola sin runtime en el servidor [E1]

La consola web MUST servirse como archivos estáticos desde Caddy. El servidor MUST NOT necesitar Node.js.

#### Scenario: Sin Node

- GIVEN el servidor instalado
- WHEN se listan servicios y procesos
- THEN no hay `node.exe` y la consola carga y permite iniciar sesión

### Requirement: Upgrade y desinstalación [E1]

El upgrade MUST verificar hashes, MUST correr un backup antes de `shieldd migrate` y MUST conservar los binarios anteriores para volver atrás. La desinstalación MUST quitar servicios, reglas de firewall, tareas programadas y orígenes del Event Log, y MUST conservar datos, secretos y backups salvo pedido explícito; los backups MUST NOT borrarse nunca.

#### Scenario: Upgrade

- GIVEN la versión N sana
- WHEN se instala la N+1
- THEN hay un backup previo, las migraciones corren, los servicios quedan con la N+1, el chequeo da sano y los datos siguen

#### Scenario: Upgrade fallido

- GIVEN una N+1 cuya migración falla
- WHEN corre el upgrade
- THEN el instalador vuelve a los binarios de la N, los servicios quedan con la N y la guía indica restaurar el backup previo

#### Scenario: Desinstalación

- GIVEN una instalación sana
- WHEN se desinstala sin pedir borrar datos
- THEN no quedan servicios, reglas, tareas ni orígenes del Event Log del producto, y datos, secretos y backups siguen en disco

### Requirement: Salud y guía en español [E1]

Cada servicio MUST exponer chequeo de salud. La guía de instalación en Windows Server, upgrade, desinstalación, backup y restore, rollback y piloto MUST estar en español.

#### Scenario: Guía completa

- GIVEN un operador con un Windows Server limpio
- WHEN sigue la guía de instalación
- THEN llega a un servidor sano sin pasos que no estén en la guía

### Requirement: Despliegue alternativo con docker compose (alternativa Linux) [E1]

Para clientes que lo pidan, el `docker compose` de `deploy/` MAY usarse en Linux. MUST conservar secretos por archivo, TLS en el proxy, redes internas sin publicar PostgreSQL ni NATS, y la misma consola estática. MUST NOT ser el despliegue de referencia ni bloquear cambios del despliegue en Windows.

#### Scenario: Instalación limpia (alternativa)

- GIVEN un Linux limpio con Docker y un dominio apuntando a él
- WHEN se copia el ejemplo de configuración, se completa y se ejecuta compose
- THEN servidor, bus, base y proxy quedan sanos

#### Scenario: Variable obligatoria faltante (alternativa)

- GIVEN un `.env` sin una variable obligatoria
- WHEN se ejecuta compose
- THEN el servicio falla con un mensaje que nombra la variable
