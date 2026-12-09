# Delta for product-security

## ADDED Requirements

### Requirement: Cuatro ojos para cambios que reducen protección [E2]

Este control entra con la capacidad de respuesta que protege: en E1 (solo sombra) rige "Cambios de política con una persona en sombra". Un cambio de política que reduce protección (alta de allowlist, subir umbrales, bajar pesos o topes, acortar el decaimiento, quitar ubicaciones de canarios, pasar a sombra o apagar el auto-aislamiento, marcar un host `protegido`, agregar `mgmt_ips`) MUST quedar pendiente y sin firmar hasta que lo apruebe un SEGUNDO usuario del mismo tenant, distinto del solicitante, con rol approver u owner y re-autenticación TOTP. La aprobación MUST atarse a la versión base y al diff exactos, MUST usarse una sola vez y MUST vencer a las 24 h. Un cambio que solo aumenta protección MUST requerir una sola persona con TOTP.

#### Scenario: Allowlist aprobada por un segundo usuario

- GIVEN un owner que pide allowlistear un binario por SHA-256
- WHEN un approver distinto revisa el diff y aprueba con TOTP
- THEN el servidor firma la versión nueva, la publica y audita solicitante y aprobador

#### Scenario: Falta el segundo aprobador

- GIVEN un pedido pendiente que agrega una entrada a la allowlist
- WHEN pasan 24 h sin aprobación
- THEN el pedido vence, la política no se firma y los agentes siguen con la versión vigente

#### Scenario: Autoaprobación

- GIVEN un owner que pidió un cambio que reduce protección
- WHEN intenta aprobarlo él mismo, desde otra sesión o dispositivo
- THEN se rechaza y se audita el intento

#### Scenario: Aprobador sin rol

- GIVEN un pedido pendiente
- WHEN un analista intenta aprobarlo
- THEN se responde prohibido y el pedido sigue pendiente

#### Scenario: Aprobación reutilizada

- GIVEN una aprobación ya usada para firmar la versión 12
- WHEN se reenvía para firmar otro diff o la misma versión otra vez
- THEN se rechaza y se audita

#### Scenario: Versión base cambiada

- GIVEN un pedido armado sobre la versión 12
- WHEN se publica la versión 13 antes de aprobarlo
- THEN el pedido queda desactualizado, no puede aprobarse y hay que rehacerlo sobre la 13

#### Scenario: Cambio que aumenta protección

- GIVEN un owner con TOTP vigente
- WHEN baja el umbral Critical de 95 a 90
- THEN la versión se firma sin segundo aprobador

#### Scenario: Tenant con un solo usuario elegible

- GIVEN un tenant con un único owner y ningún approver
- WHEN ese owner pide un cambio que reduce protección
- THEN el pedido no puede aprobarse y la consola indica que falta un segundo usuario elegible

### Requirement: Cambios de política con una persona en sombra [E1]

Mientras el agente solo observe (E1), los cambios de política, incluidos allowlist y `protegido`, MUST poder hacerlos UNA persona con rol owner (o analyst desde un falso positivo, para la allowlist), con re-autenticación TOTP, y MUST quedar auditados con el actor. El servidor MUST NOT permitir `auto_response_enabled` en E1, y en E2 MUST exigir los cuatro ojos activos antes de permitirlo en cualquier tenant.

#### Scenario: Allowlist en sombra

- GIVEN un owner con TOTP vigente en un tenant en modo sombra
- WHEN agrega una entrada de allowlist por SHA-256
- THEN se firma la versión nueva sin segundo aprobador y se audita al actor

#### Scenario: Sin TOTP vigente

- GIVEN un owner sin re-autenticación TOTP reciente
- WHEN intenta cambiar la política
- THEN no cambia nada

#### Scenario: Auto-respuesta sin cuatro ojos

- GIVEN el servidor con los cuatro ojos sin activar
- WHEN un owner intenta activar `auto_response_enabled`
- THEN se rechaza

### Requirement: Acciones de emergencia con una sola persona [E2]

El kill switch (global, por tenant o por host) y la liberación de un host aislado MUST poder ejecutarlos una sola persona con el rol requerido y re-autenticación TOTP, sin segundo aprobador. Cada uso MUST auditarse y MUST disparar el aviso fuera de banda.

#### Scenario: Kill switch durante un incidente

- GIVEN un owner con TOTP vigente
- WHEN activa el kill switch del tenant
- THEN se aplica sin esperar a otro usuario, se audita y se envía el aviso fuera de banda

#### Scenario: Liberación sin TOTP

- GIVEN un approver cuya re-autenticación TOTP falla
- WHEN pide liberar un host aislado
- THEN no se emite la orden y se audita el intento

### Requirement: Guardrails del agente [E1]

El agente MUST validar toda política firmada contra límites embebidos en su binario, que el servidor no puede cambiar, también al cargarla de su caché. En E1 aplican los límites numéricos, de canarios y de allowlist; las reglas de `mgmt_ips` y `server_ips` y el registro de reducciones aceptadas entran en E2, con el aislamiento que protegen. MUST rechazarla entera, conservar la vigente, registrarlo en su auditoría local y reportarlo si la política: apaga la detección por canarios o la deja sin ubicaciones; contiene ítems de allowlist sin SHA-256 ni firmante verificado (en particular rutas en ubicaciones escribibles por el usuario como `%TEMP%`, `%APPDATA%`, `Downloads` o el perfil); usa firmante o hash comodín; fija umbrales, topes o decaimiento fuera de rango seguro; o amplía `mgmt_ips` o `server_ips` más allá del límite. Cada política aceptada que reduce protección MUST quedar en la auditoría local y MUST reportarse al servidor. Estos controles MUST valer aunque el servidor esté comprometido.

#### Scenario: Servidor comprometido allowlistea `%TEMP%\x.exe`

- GIVEN un sobre con firma válida del tenant cuya allowlist incluye `%TEMP%\x.exe` sin hash ni firmante
- WHEN el agente lo recibe
- THEN rechaza la política, sigue con la vigente, registra el rechazo en su auditoría local y lo reporta

#### Scenario: Canarios apagados

- GIVEN una política firmada con la detección por canarios apagada
- WHEN el agente la valida
- THEN la rechaza y los canarios siguen activos

#### Scenario: Umbral para aislar todo

- GIVEN una política firmada con el umbral Critical en 40
- WHEN el agente la valida
- THEN la rechaza por umbral fuera de rango

#### Scenario: Una sola señal alcanza Critical

- GIVEN una política firmada con tope 0.95 para `mass_file_modification` y Critical en 90
- WHEN el agente la valida
- THEN la rechaza porque una sola señal no canario no puede alcanzar Critical

#### Scenario: Hueco en el aislamiento [E2]

- GIVEN una política firmada con `mgmt_ips` igual a `0.0.0.0/0`
- WHEN el agente la valida
- THEN la rechaza

#### Scenario: Reducción aceptada [E2]

- GIVEN una política aprobada por cuatro ojos con una entrada nueva de allowlist por SHA-256
- WHEN el agente la aplica
- THEN registra en su auditoría local la versión, el diff y quién la pidió y aprobó, y lo reporta (encolado si no hay red)

#### Scenario: Orden `isolate` sin evidencia local

- GIVEN un host cuyo score local no llegó a Medium (40) en las últimas 24 h
- WHEN el agente recibe un `isolate` válido y firmado por el servidor
- THEN lo rechaza, lo registra en su auditoría local y lo reporta (ver `host-isolation`, "Aislamiento solo con evidencia local")

#### Scenario: Replay de una política vieja

- GIVEN un agente con la versión 12 aplicada
- WHEN recibe otra vez el sobre firmado de la versión 10, más permisiva
- THEN lo rechaza por `seq` y lo audita

### Requirement: Aviso fuera de banda [E2]

Las políticas que reducen protección, el kill switch, las liberaciones y los cambios sobre owners (alta, baja, cambio de email) y el registro de un dispositivo móvil MUST disparar un email a TODOS los owners activos del tenant, independiente de la sesión web que hizo el cambio. El kill switch global MUST avisar a los owners de todos los tenants y a los `platform_admin`. El email MUST NOT incluir enlaces de acción ni tokens. Una falla de envío MUST NOT bloquear la acción y MUST verse en la consola.

#### Scenario: Sesión secuestrada reduce protección

- GIVEN un tenant con dos owners, uno con la sesión robada
- WHEN se firma una política que reduce protección
- THEN ambos owners reciben en <= 5 min un email con acción, actor, aprobador, hora e IP de origen

#### Scenario: Cambio del email de un owner

- GIVEN una sesión que cambia el email de un owner
- WHEN se guarda el cambio
- THEN la dirección anterior y los demás owners reciben el aviso

#### Scenario: Dispositivo móvil registrado

- GIVEN un tenant con dos owners
- WHEN se registra un dispositivo móvil para aprobaciones
- THEN ambos owners reciben en <= 5 min un email con usuario, dispositivo, hora e IP de origen, aunque el registro haya pasado login y TOTP

#### Scenario: Relay SMTP caído

- GIVEN el relay SMTP inalcanzable
- WHEN se activa el kill switch
- THEN el kill switch se aplica igual, el envío se reintenta y la consola muestra "aviso no entregado"

### Requirement: Sobre firmado con lista de firmas [E1]

El sobre firmado (política, comando, kill switch, intel) MUST llevar una LISTA de firmas (`sigs`, cada una con su `kid`), aunque el MVP emita una sola. El agente MUST aceptar el sobre si al menos una firma válida corresponde a la clave del tenant fijada al enrolar, MUST ignorar las firmas de claves desconocidas y MUST rechazar un sobre sin firmas. El formato MUST permitir sumar más adelante la firma de un aprobador sin cambiar el sobre (decisión C2, fase 2).

#### Scenario: Sobre con una sola firma

- GIVEN un sobre del servidor con una firma válida del tenant
- WHEN el agente lo recibe
- THEN lo acepta

#### Scenario: Firma extra de clave desconocida

- GIVEN un sobre con la firma válida del tenant y otra de un `kid` desconocido
- WHEN el agente lo recibe
- THEN acepta por la firma del tenant e ignora la otra

#### Scenario: Sobre sin firmas

- GIVEN un sobre con `sigs` vacío
- WHEN el agente lo recibe
- THEN lo rechaza y lo audita

### Requirement: Copia externa de la auditoría [E2]

El servidor MUST poder copiar cada entrada de `audit_log` a un bucket compatible con S3 con Object Lock, como objetos inmutables que conserven la cadena de hash. La función MUST estar apagada por defecto, MUST configurarse por secretos `*_FILE`, MUST NOT bloquear la acción auditada si falla y MUST mostrar en la consola cuando la copia se atrasa. Antes de vender (decisión C5), MUST estar habilitada.

#### Scenario: Servidor comprometido borra la auditoría

- GIVEN la copia externa habilitada y un atacante con acceso a Postgres que reescribe `audit_log`
- WHEN se verifica la cadena contra la copia externa
- THEN la verificación detecta la diferencia y el bucket conserva las entradas originales

#### Scenario: Bucket inalcanzable

- GIVEN la copia externa habilitada y el bucket caído
- WHEN se activa el kill switch
- THEN el kill switch se aplica igual, la copia se reintenta y la consola muestra "copia externa atrasada"

#### Scenario: Apagada en el piloto

- GIVEN un despliegue sin `AUDIT_OFFSITE_ENABLED`
- WHEN corre el worker
- THEN no se envía nada fuera del servidor

### Requirement: Sin actualización remota del agente [E1]

En el MVP el agente MUST NOT descargar ni ejecutar binarios ordenados por el servidor. Las actualizaciones MUST llegar solo por un instalador firmado que distribuye el administrador del cliente (GPO, Intune o manual) y MUST conservar identidad, política cacheada y cola de eventos. Una actualización remota futura MUST verificar firmas antes de ejecutar.

#### Scenario: Comando de actualización

- GIVEN un servidor, legítimo o comprometido
- WHEN envía un sobre firmado con un tipo de comando desconocido, como `update`
- THEN el agente lo rechaza y lo audita

#### Scenario: Actualización por GPO

- GIVEN un agente enrolado
- WHEN el administrador instala la versión nueva con el instalador firmado
- THEN el host conserva identidad, política y cola, y reporta la versión nueva en el heartbeat

### Requirement: Secretos del plano de control [E1]

`SHIELD_MASTER_KEY`, las contraseñas de base y las claves de API MUST NOT estar en el repositorio, en variables de entorno ni en archivos de configuración en producción: MUST leerse por variables `*_FILE` de archivos con acceso restringido. En el despliegue de referencia (Windows Server) son archivos en `C:\ProgramData\Shield\secrets` con ACL por SID y sin herencia (ver `control-plane-deployment`, "Secretos del host con ACL restrictivas"); en la alternativa Linux, Docker secrets con modo `0400`. La clave de la CA raíz MUST quedar fuera del servidor. La rotación MUST estar documentada y el respaldo del directorio de secretos MUST estar cifrado y fuera del servidor.

#### Scenario: Master key en variable de entorno

- GIVEN un despliegue de producción con `SHIELD_MASTER_KEY` como variable de entorno o dentro del archivo de configuración del servicio
- WHEN arranca `shieldd`
- THEN no arranca y el mensaje indica usar el archivo secreto

#### Scenario: Archivo secreto con permisos amplios

- GIVEN el archivo de la master key legible por otra cuenta (una ACE de más en Windows, modo de grupo u otros en Linux)
- WHEN arranca `shieldd`
- THEN no arranca y nombra el archivo

#### Scenario: Rotación de la master key

- GIVEN una master key a rotar
- WHEN se sigue el runbook
- THEN las claves guardadas quedan re-cifradas con la nueva, la vieja deja de servir y los agentes no notan el cambio

### Requirement: Superficie de administración restringible [E1]

El despliegue MAY restringir `app.<dominio>` a una lista de redes (IP o VPN) configurable en Caddy, apagada por defecto. La restricción MUST NOT cortar el enrolamiento de agentes, la API móvil ni el canal `agents.<dominio>`, que tienen su propia autenticación.

#### Scenario: Consola desde fuera de la lista

- GIVEN la restricción activa con la red de la oficina
- WHEN alguien abre la consola desde otra IP
- THEN el proxy responde prohibido sin llegar a la API

#### Scenario: Enrolamiento con la restricción activa

- GIVEN la restricción activa
- WHEN un agente de un sitio cliente se enrola
- THEN el enrolamiento funciona

### Requirement: Canal autenticado entre el proxy y la API [E1]

En Windows, loopback lo comparte cualquier proceso local, así que no es frontera de confianza. En el despliegue de referencia la API MUST aceptar solo conexiones TLS de Caddy autenticadas con su certificado de cliente (CA local del proxy) y MUST creer `X-Forwarded-For` y `X-Client-Cert-Sha256` solo por ese canal. Caddy MUST pisar `X-Client-Cert-Sha256` en `agents.<dominio>` y MUST borrarlo en `app.<dominio>`. En producción en Windows, `shieldd api` MUST NOT arrancar sin ese canal configurado.

#### Scenario: Proceso local sin certificado

- GIVEN un proceso local sin el certificado de cliente de Caddy
- WHEN se conecta a la API en 127.0.0.1 con `X-Client-Cert-Sha256` y `X-Forwarded-For` inventados
- THEN el handshake TLS falla y la solicitud no llega a ningún handler

#### Scenario: Encabezado falsificado desde Internet

- GIVEN un cliente de Internet que envía `X-Client-Cert-Sha256` a `app.<dominio>`
- WHEN Caddy reenvía la solicitud a la API
- THEN el encabezado llega borrado y la API no ve el valor del cliente

#### Scenario: Canal sin configurar

- GIVEN `SHIELD_ENV=production` en Windows sin los archivos del canal del proxy
- WHEN arranca `shieldd api`
- THEN no arranca y nombra la variable faltante

### Requirement: Consola con CSP estricta sin runtime de servidor [E1]

La consola MUST servirse con una Content-Security-Policy sin `unsafe-inline` ni `unsafe-eval`, donde los scripts se permiten solo por hashes SHA-256 calculados en el build más `strict-dynamic`, con `object-src 'none'`, `base-uri 'none'` y `frame-ancestors 'none'`. El build MUST fallar si una página exportada tiene un script inline sin hash, un manejador de eventos inline, una URL `javascript:` o un script de otro origen.

#### Scenario: Script inyectado

- GIVEN una página de la consola
- WHEN un atacante logra insertar un `<script>` inline o un `<script src>` en el HTML
- THEN el navegador no lo ejecuta y registra la violación

#### Scenario: Manejador inline en el build

- GIVEN un cambio que deja un atributo `onclick` en el HTML exportado
- WHEN corre el build
- THEN falla y nombra la página

#### Scenario: Sin violaciones en uso normal

- GIVEN la consola publicada
- WHEN se recorre el login y las vistas de E1 en Chromium, Firefox y WebKit
- THEN no hay ninguna violación de CSP

### Requirement: Desarrollo seguro en CI [E1]

Desde el primer PR, el CI MUST correr `govulncheck`, `gosec`, `gitleaks` (CLI) y `pnpm audit`, y MUST fallar ante vulnerabilidades alcanzables, hallazgos altos sin justificar, secretos o dependencias npm altas o críticas. El repo MUST tener Dependabot, MUST fijar las GitHub Actions por SHA y MUST dar al `GITHUB_TOKEN` permisos mínimos (solo lectura por defecto). Cada release MUST publicar un SBOM generado con syft.

#### Scenario: Secreto en un PR

- GIVEN un PR que agrega una clave privada
- WHEN corre el CI
- THEN `gitleaks` la detecta y el CI falla

#### Scenario: Vulnerabilidad alcanzable

- GIVEN un módulo Go con una vulnerabilidad conocida en una función que el código llama
- WHEN corre el CI
- THEN `govulncheck` falla

#### Scenario: Acción sin fijar

- GIVEN un workflow que referencia una acción por tag
- WHEN corre el CI
- THEN el chequeo de fijación por SHA falla

#### Scenario: Release con SBOM

- GIVEN un tag de release
- WHEN corre el workflow de release
- THEN el release publica el SBOM junto a los artefactos

### Requirement: Divulgación y respuesta a compromiso de plataforma [E1]

El repo MUST tener `SECURITY.md` con la política de divulgación. MUST existir `docs/runbooks/platform-compromise.md` con rotación de claves de tenant, rotación de CA, re-enrolamiento y uso del kill switch, y MUST ensayarse en laboratorio antes del primer cliente pago. El documento entra en E1; el código de rotación y el ensayo completo, en E2.

#### Scenario: Simulacro de clave de tenant filtrada

- GIVEN un laboratorio con agentes enrolados y una clave de tenant dada por filtrada
- WHEN se sigue el runbook
- THEN los agentes quedan re-enrolados con claves nuevas, rechazan sobres firmados con la clave vieja y se registra la duración del procedimiento

#### Scenario: Reporte externo

- GIVEN un investigador que encontró una vulnerabilidad
- WHEN lee `SECURITY.md`
- THEN sabe a dónde escribir en privado y qué plazos de respuesta esperar

### Requirement: Simulador `ransim` solo para laboratorio [E1]

`ransim` MUST vivir en un módulo Go propio con build tag de laboratorio y MUST NOT incluirse en el binario del agente, el instalador ni los artefactos de release. MUST negarse a correr sin el archivo marcador de laboratorio o fuera de la ruta permitida, y sus cambios MUST revertirse con la clave conocida.

#### Scenario: Sin marcador de laboratorio

- GIVEN un equipo sin el archivo marcador
- WHEN se ejecuta `ransim`
- THEN termina sin tocar ningún archivo

#### Scenario: Ruta fuera del laboratorio

- GIVEN el marcador presente
- WHEN se apunta `ransim` a `C:\Users`
- THEN se niega y no toca nada

#### Scenario: Fuga al producto

- GIVEN un cambio que hace que el agente importe `ransim`
- WHEN corre el CI
- THEN el test de arquitectura falla

#### Scenario: Reversión

- GIVEN archivos cifrados por `ransim`
- WHEN se corre `ransim restore`
- THEN vuelven a su contenido original
