## Exploración: MVP "detectar y aislar" (ransomware-shield)

Fecha: 2026-12-08. Proyecto greenfield: no hay código, se investigó el DOMINIO y las opciones técnicas.
Leyenda: [V] verificado en fuente web durante esta exploración. [NV] no pude verificarlo, sale de conocimiento previo y hay que confirmarlo antes de decidir.

---

## Resumen ejecutivo (la respuesta primero)

| # | Tema | Recomendación | Esfuerzo |
|---|------|---------------|----------|
| 1 | Agente endpoint | Agente propio liviano (Go) con ETW + WFP. Wazuh/Sysmon quedan como fuente opcional de telemetría, NO en el camino caliente | Alto |
| 2 | Sensor de red | Fuera del MVP. Fase 2: Zeek (metadatos SMB, BSD) y después Suricata + ET Open | Medio |
| 3 | Scoring y canarios | Scoring en el agente (decisión local). Colector de sitio recién en fase 2. Canarios gestionados por el agente | Medio |
| 4 | Servidor central | Go + NATS JetStream + Postgres (RLS por tenant). ClickHouse recién cuando el volumen lo pida | Medio |
| 5 | Web + mobile | Next.js + Expo (React Native), tipos compartidos. Aprobación con challenge firmado + biometría | Medio |
| 6 | Reportes LLM | Reporte base por plantilla (sin LLM) inmediato; Claude agrega narrativa después, sin herramientas y con datos delimitados | Bajo |
| 7 | Licencias | Agente propio = sin problema GPL. Si se usa Wazuh/Suricata, mantenerlos como procesos separados | Bajo |
| 8 | Alcance MVP | Agente Windows + canarios + score + aislamiento WFP + servidor + web + push de aprobación + reporte. Todo lo demás, después | Alto |

**Listo para Proposal: Sí**, con 6 decisiones de negocio abiertas (sección final).

---

## 1. Estado actual

Greenfield. Solo existen `openspec/config.yaml` y `.editorconfig`. Restricciones ya acordadas (no se discuten): sin LLM en el camino caliente, edge-first, score = severidad x confianza, canarios, aislamiento desde el agente, backups inmutables por diseño, 2 a 4 semanas en modo sombra.

Contexto de mercado relevante [V]: Microsoft Defender for Endpoint ya tiene aislamiento de dispositivo (completo y selectivo, mantiene canal con el servicio de Defender) y "attack disruption" con aislamiento automático (en preview para Plan 2 según iTnews; Microsoft reporta cortar un ataque multi-etapa en ~128 segundos). Si la empresa piloto ya usa Defender, conviene tratarlo como FUENTE de señales (eventos de Controlled Folder Access, detecciones) y no competir a ciegas.

---

## 2. Pregunta 1: agente de endpoint

### Opciones

| Opción | Latencia detección → aislamiento | Pros | Contras | Esfuerzo |
|--------|----------------------------------|------|---------|----------|
| A. Wazuh agent + Sysmon + active response | Segundos a decenas de segundos: el agente manda al manager, el manager evalúa reglas, vuelve la orden de active response (script en Windows) | Madurez, FIM en tiempo real, reglas listas, comunidad | La decisión es del MANAGER: sin manager no hay aislamiento (rompe edge-first). Active response en Windows son ejecutables/scripts. GPLv2. Sysmon no registra escrituras a archivos existentes (solo creación EID 11, borrado EID 23), poco útil para detectar cifrado en sí | Medio |
| B. osquery | Minutos (consultas periódicas) o eventos limitados | Buen inventario y hunting | No es un motor de reacción en tiempo real. Descartado para camino caliente | Bajo |
| C. Agente propio (Go o Rust) con ETW + watchers + WFP | Sub-segundo a pocos segundos, decisión local | Control total de latencia, edge-first real, licencia propia, un solo binario | Hay que construir y mantener un agente (firmado, auto-update, tamper). Riesgo de conflicto con AV/EDR | Alto |
| D. Híbrido: C como motor + Wazuh/Sysmon como telemetría extra | Igual que C | Mejor de ambos, migrable | Más piezas que operar | Alto |

**Recomendación: C, con puerta abierta a D.** El requisito "aislar aunque la nube no responda" descarta A como motor. Go vs Rust: Go por velocidad de desarrollo de un equipo chico y porque ya hay bibliotecas de ETW y de WFP (por ejemplo `bi-zone/etw` y el paquete `wf` de Tailscale, ambos [NV] en licencia y mantenimiento actual). Rust sería más fino en memoria y binario, a costa de curva. Es un fork real: decisión de diseño.

### Cómo detectar rápido en Windows (señales de bajo costo)

- Canarios (ver pregunta 3): disparo instantáneo.
- ETW `Microsoft-Windows-Kernel-File`: atribuye PID a escrituras/renombres masivos, cambios de extensión, y entropía de bloques escritos [NV nivel de detalle exacto de campos].
- `ReadDirectoryChangesW` / journal USN para volumen de cambios por directorio.
- Comandos de sabotaje: `vssadmin delete shadows`, `wmic shadowcopy delete`, `bcdedit /set recoveryenabled no`, parada de servicios de backup/AV (ETW de procesos o Security 4688 con línea de comandos).
- Señales gratuitas de Defender: Controlled Folder Access bloqueos, detecciones. [NV IDs de evento exactos, validar en piloto].

Un driver minifiltro de kernel daría bloqueo previo a la escritura, pero exige firma de driver (EV + atestación de Microsoft). Fuera del MVP.

### Aislamiento en Windows

| Mecanismo | Pros | Contras |
|-----------|------|---------|
| `netsh advfirewall` / reglas de Windows Firewall | Trivial, sin dependencias | Un admin o una GPO las puede pisar o apagar; perfiles; fácil de deshacer para el atacante; orden de reglas frágil |
| WFP (Windows Filtering Platform) vía API | Filtros con peso (permit del canal de consola por encima del block-all), condición por aplicación (app-id), filtros PERSISTENTES y de boot-time que sobreviven al reinicio y a matar el agente; es la base del propio firewall de Windows | API más compleja; requiere privilegios de servicio; cuidado de no dejar el equipo huérfano |

**Recomendación: WFP** (proveedor y sublayer propios, filtros persistentes). `netsh` queda solo como fallback documentado.

Diseño del aislamiento (resumen):
1. Block all inbound/outbound IPv4/IPv6 con peso bajo.
2. Permit para el proceso del agente hacia IP:puerto del plano de control (condición app-id), con IPs resueltas ANTES de aislar (DNS queda bloqueado; guardar lista de respaldo).
3. Permit loopback y, opcional, una IP de gestión del admin.
4. Escalonado para minimizar daño: primero cortar SMB saliente (445/139) y ADMIN$ (frena propagación y cifrado de shares en segundos), luego aislamiento completo.
5. Liberación solo con orden firmada desde el servidor, más un "break-glass" offline (token local firmado) para el admin si el servidor no existe.

**Canal de consola abierto mientras está aislado**: conexión SALIENTE del agente (gRPC/NATS sobre mTLS) hacia el servidor, permitida por la regla del punto 2. Es el mismo modelo que Defender (mantiene canal con su servicio) [V].

### Tamper resistance

- Servicio con ACL restringida, binarios firmados, auto-verificación de integridad, watchdog (segundo servicio que se vigilan entre sí).
- Filtros WFP persistentes: matar el agente NO levanta el aislamiento.
- Pérdida de heartbeat desde un equipo que estaba "sano" se trata como señal (score) en el servidor.
- Límite honesto: ransomware con privilegios SYSTEM puede matar procesos no protegidos. Un proceso PPL (Protected Process Light) requiere ELAM/firma de Microsoft: fase posterior. [NV requisitos exactos]

---

## 3. Pregunta 2: sensor de red

| Opción | Qué ve | Pros | Contras |
|--------|--------|------|---------|
| Suricata 8 (GPLv2) [V versión 8.0.0 del 2025-07-08; la serie 8.0.x sigue activa, hay avisos de seguridad recientes] | Firmas (ET Open) y metadatos eve.json | Un binario, reglas comunitarias, IPS posible | Orientado a firmas, menos a comportamiento. GPLv2 |
| Zeek (licencia BSD [NV, no lo confirmó la búsqueda]) | Logs ricos de SMB (`smb_files`, `smb_mapping`), DCE-RPC, conteos | Bueno para comportamiento (tasas de renombres), existen paquetes de la comunidad con miles de nombres/extensiones de ransomware [V, fuente Corelight] | Requiere scripting; curva |
| Ambos | Complementarios | Cobertura | Doble operación |

Señales de ransomware visibles en SMB: ráfagas de SET_INFO (renombres) y CREATE sobre muchos archivos, notas de rescate con nombres conocidos, acceso a ADMIN$/C$, creación de servicios remotos (PsExec-like vía svcctl), propagación lateral de un host a muchos.

Límites: SMB3 con cifrado oculta el contenido (los nombres de archivo dejan de verse; queda volumen y patrón). Requiere SPAN/mirror port o TAP: los switches del piloto son desconocidos. [NV]

**Recomendación: sin sensor de red en el MVP.** El agente en el endpoint ve más y antes. Fase 2: Zeek primero (comportamiento SMB y correlación lateral), Suricata + ET Open después (firmas). El sensor alimenta el mismo score como una fuente más.

---

## 4. Pregunta 3: motor de scoring y canarios

### Dónde corre

| Opción | Pros | Contras |
|--------|------|---------|
| En el agente | Decide sin red, latencia mínima, cumple edge-first | Solo ve su host; reglas se actualizan por push |
| Colector de sitio (VM/contenedor en la LAN) | Correlaciona entre hosts (propagación lateral) y con el sensor de red | Punto extra a operar; si cae, el agente debe seguir solo |
| Solo en el servidor | Simple | Rompe edge-first |

**Recomendación**: agente = fuente de verdad del score local y del aislamiento; el servidor agrega y correlaciona entre hosts (alerta de campaña, "3 hosts en High en 5 min"). Colector de sitio en fase 2 junto al sensor de red.

### Modelo del score

- Cada señal: `severidad x confianza`. Acumulación en ventana corta (ej. 60 a 300 s) con decaimiento, combinación tipo "noisy-OR" para que señales independientes sumen sin pasar de 100.
- Umbrales acordados: Critical >= 90 aislar; High 70 a 89 pedir aprobación. Calibrar en modo sombra.
- Disparos directos: canario tocado por proceso no permitido = 100 instantáneo, salvo allowlist de procesos (backup, AV, indexador).
- Mitigación de falsos positivos (regla del proyecto): allowlist por hash/firma de proceso, umbrales por ventana, perfil "servidor crítico" que NO se auto-aísla (siempre aprobación humana), modo sombra de 2 a 4 semanas.

### Canarios

- Despliegue: el agente crea archivos señuelo (docx/xlsx/pdf plausibles) en rutas de usuario y en shares, con nombres que ordenan primero alfabéticamente (muchos cifradores recorren en orden) y rotación de nombres para que no se fingerprintee.
- Vigilancia: `ReadDirectoryChangesW`/USN + ETW para atribuir PID. Eventos de escritura/renombre/borrado disparan; la LECTURA no (AV e indexadores leen).
- Excluir los canarios de backup, indexación y AV para no generar ruido.
- Aviso: ransomware que cifra solo ciertas extensiones o empieza por directorios no vigilados puede tardar en tocar un canario; por eso se combinan con las señales de comportamiento.

---

## 5. Pregunta 4: servidor central

| Capa | Opciones | Recomendación |
|------|----------|---------------|
| API | Go (comparte modelos con agente), Node/TypeScript (comparte con web), Python | Go. Un solo lenguaje agente+servidor reduce fricción en equipo chico |
| Ingesta | NATS JetStream, Kafka, Redis Streams | **NATS JetStream**: binario único, cabe en un Docker, soporta cuentas por tenant, mTLS y escala a cluster/leaf nodes. Kafka es sobredimensionado para el MVP. Redis Streams: menos garantías de durabilidad |
| Storage | Postgres (+Timescale), OpenSearch, ClickHouse | **Postgres** con particionado por tiempo para alertas/incidentes/hosts. No guardar telemetría cruda de todos los hosts: solo eventos normalizados y ventana alrededor de incidentes. ClickHouse cuando haya volumen. (Timescale: parte de sus features tienen licencia propia [NV], evitable al inicio) |
| Multi-tenancy | DB por tenant, esquema por tenant, tabla compartida con `tenant_id` + RLS | **Tabla compartida + Row-Level Security** de Postgres, cuenta NATS y certificados de agente por tenant. Migrable a DB dedicada para clientes grandes/on-prem |
| Canal agente | gRPC stream o NATS sobre mTLS | Conexión saliente, enrolamiento con token de un solo uso, certificado por agente rotable |

Despliegue MVP: `docker compose` en un único servidor Linux (api, nats, postgres, web, worker de reportes, reverse proxy con TLS). Diseño sin estado en api/workers para escalar a varios nodos.

---

## 6. Pregunta 5: web y mobile

| Opción | Pros | Contras |
|--------|------|---------|
| Next.js + Expo/React Native | Un lenguaje (TS), tipos compartidos desde OpenAPI, ecosistema grande | Dos apps igual |
| Next.js + Flutter | UI mobile muy consistente | Otro lenguaje, no se comparten tipos |
| PWA con push | Un solo código | Push en iOS y biometría nativa son más limitados [NV estado actual] |

**Recomendación**: Next.js + Expo. Push directo con FCM/APNs (evitar depender de un relay intermedio para algo crítico).

### Seguridad de "aprobar aislamiento" desde el celular

- El push lleva solo `incident_id` y un texto genérico; el detalle se pide autenticado a la API.
- La aprobación es un challenge firmado: el servidor emite un nonce de un solo uso con TTL corto, ligado a `incident_id + host + acción`; el celular lo firma con una clave guardada en Secure Enclave/Keystore, protegida por biometría (equivalente a passkey/WebAuthn).
- Registro de auditoría inmutable (quién, cuándo, desde qué dispositivo).
- Nunca acción directa desde el botón de la notificación sin autenticar.
- Anti-fatiga: límite de aprobaciones, mensaje claro del impacto (qué host, qué rol).
- Política de timeout si nadie responde en High (escalar a otro aprobador o auto-aislar): decisión de negocio.

---

## 7. Pregunta 6: reportes con LLM

Flujo: aislamiento → **reporte base inmediato generado por PLANTILLA** (host, hora, señales, score, estado) → recién después un job asíncrono pide a Claude la narrativa (resumen para humanos, línea de tiempo, siguientes pasos). Así el "incident report inmediato" nunca depende del LLM.

Modelos [NV nombres y precios exactos]: la búsqueda mostró referencias a Haiku 5.5 y Sonnet 5.5 en listados de terceros, y un rate card con precios que no coinciden entre fuentes. Antes de fijar costos, confirmar en la página oficial de precios. El costo por incidente es chico (pocos miles de tokens), el riesgo es de diseño, no de presupuesto.

Mitigación de prompt injection (los logs son controlados por el atacante):
1. El LLM NO tiene herramientas ni puede ejecutar acciones ni enviar mensajes por sí solo.
2. Entrada preprocesada por código: campos normalizados y truncados; strings crudos (nombres de archivo, líneas de comando) van dentro de bloques delimitados marcados como DATOS NO CONFIABLES, con límite de largo.
3. Salida con esquema JSON validado; el texto se renderiza escapado (sin HTML, sin links auto-clickeables, sin seguir URLs).
4. Los hechos duros (hosts, hashes, horarios) los pone la plantilla, no el modelo; el modelo solo agrega narrativa y se muestra rotulado "generado por IA".
5. Reglas de detección propuestas por IA: nunca se activan sin aprobación humana (ya acordado).
6. Datos sensibles: decidir qué campos salen hacia la API (ver decisiones abiertas).

---

## 8. Pregunta 7: licencias

(No es asesoramiento legal; validar con abogado antes de vender.)

| Componente | Licencia | Impacto |
|------------|----------|---------|
| Wazuh | GPLv2 [NV, conocimiento previo; la búsqueda no lo confirmó] | Proceso separado que se comunica por red = agregación, el código propio puede ser cerrado. Si se modifica y se DISTRIBUYE (instalador, imagen on-prem), hay que ofrecer el código de esos componentes. En SaaS puro GPLv2 no tiene cláusula de red (eso es AGPL) |
| Suricata | GPLv2 [V]; OISF ofrece además licencia propietaria [V, diapositiva FOSDEM] | Igual que Wazuh |
| Zeek | BSD [NV] | Permisiva, sin restricción relevante |
| Agente propio | Propia | Sin problema. Evitar linkear librerías GPL dentro del agente |
| Reglas y feeds | Sigma: DRL 1.1 (atribución). abuse.ch: licencia abierta tipo CC0 [NV]. ET Open: BSD [NV]. YARA: BSD. MISP: AGPL (usarlo como servicio separado) [todo NV] | Revisar términos de cada feed para uso comercial y para redistribuir dentro del producto |

Conclusión: elegir el agente propio (recomendación 1) elimina el principal riesgo de contaminación GPL en lo que se VENDE; los GPL quedan como componentes opcionales y aislados.

---

## 9. Estado de Wazuh (dato de decisión) [V]

- Rama estable 4.14: última patch vista 4.14.11 (2026-11-25).
- Wazuh 5.0: beta/RC, GA "pronto" según posts sin fecha; la lista de correo indica que NO hay upgrade in-place desde 4.x. Elegir Wazuh como base hoy implica apostar a 4.14 y migrar luego, o esperar 5.0. Otro punto a favor de no depender de él en el camino caliente.

---

## 10. Pregunta 8: alcance del MVP

| Entra en el MVP | Fase 2 | Más adelante |
|-----------------|--------|--------------|
| Agente Windows: canarios, ETW/FS watchers, señales de sabotaje (VSS/bcdedit/servicios) | Colector de sitio + correlación entre hosts | Sensor de red Zeek/Suricata |
| Scoring local + termómetro | Integración con firewall/switch (API) como segunda capa | Driver minifiltro, PPL/ELAM |
| Aislamiento WFP + liberación firmada + break-glass | Feeds comunitarios (abuse.ch, Sigma, YARA) con aprobación humana | Agente Linux/macOS |
| Modo sombra (solo registra lo que HABRÍA hecho) | Playbooks adicionales | Reglas propuestas por IA con flujo de aprobación |
| Servidor Docker (API, NATS, Postgres), multi-tenant básico (RLS) | Verificación activa de postura de backups (APIs Veeam/S3) | ClickHouse, cluster |
| Web (hosts, score, incidentes, aprobar/liberar) y app mobile (push + aprobar) | | |
| Reporte base por plantilla + narrativa Claude | | |
| Backups: checklist de postura manual + alerta Critical ante intento de borrado (VSS/Veeam/servicios) | | |

Realismo: es un alcance ambicioso para equipo chico. El camino crítico es agente + aislamiento + modo sombra. Web/mobile pueden ser mínimos (lista de hosts, incidente, botón aprobar). Sugerencia de corte en dos entregas: (1) agente + servidor + web mínima en sombra; (2) mobile + auto-aislamiento + reportes.

---

## 11. Riesgos

1. **Falso positivo aísla un servidor crítico** (DC, file server, ERP): parada de negocio. Mitigar con perfil "no auto-aislar servidores", allowlists, sombra obligatoria, liberación rápida.
2. **Evasión o tamper**: ransomware con privilegios mata el agente; sin driver de kernel hay una ventana. Mitigar con WFP persistente, watchdog, heartbeat como señal, canarios, y asumir pérdida mínima aceptada.
3. **Pérdida de archivos antes del aislamiento** por cifrado rápido (miles de archivos por minuto en variantes modernas [NV cifra exacta]): canarios y corte de SMB primero reducen el daño, no lo eliminan. Fijar expectativa con el cliente.
4. Conflictos con AV/EDR: un agente que usa ETW/WFP y toca el firewall puede ser marcado como sospechoso. Requiere firma de código (certificado) y prueba con Defender del piloto.
5. Scope creep: querer cubrir red, backups, feeds e IA en la primera versión.
6. Fatiga de aprobaciones o aprobación fraudulenta desde mobile.

---

## 12. Decisiones abiertas para el usuario (solo negocio)

1. **SaaS multi-tenant, on-prem por cliente, o ambos?** Define cómo se vende, soporte y qué licencias importan.
2. **Presupuesto para certificado de firma de código** (necesario para distribuir el agente sin fricción) y para la API de Claude.
3. **Política para servidores críticos**: nunca auto-aislar (siempre humano) o permitir auto-aislar con excepciones?
4. **Qué pasa si nadie aprueba un High**: escalar, auto-aislar tras N minutos, o solo seguir alertando?
5. **Privacidad**: qué datos del cliente pueden enviarse a un LLM externo (rutas, nombres de archivo, usuarios)? Puede requerir cláusulas contractuales.
6. **Tamaño y composición del piloto**: cantidad de equipos, servidores incluidos, y si ya usan Defender o algún EDR.

### Ready for Proposal
**Sí.** Con las decisiones 1, 3 y 4 respondidas el proposal puede cerrar alcance y política de respuesta; el resto se puede resolver en design.

---

## Fuentes consultadas

- Wazuh release notes 4.14.x: documentation.wazuh.com/4.14/release-notes/
- Wazuh 5.0 beta/RC: grupo Google de Wazuh y posts de la comunidad (sin GA oficial confirmado)
- Suricata 8.0.0: forum.suricata.io (release del 2025-07-08), OISF
- Microsoft Defender for Endpoint, aislamiento: learn.microsoft.com/defender-endpoint/ (isolation exclusions, respond machine alerts), iTnews (auto-isolation trial), blog de Microsoft Security (attack disruption)
- Cobertura de ransomware en Zeek/Suricata: Corelight, Stamus Networks, Elastic
- Precios/modelos Claude: múltiples fuentes que no coinciden, NO confirmados con la página oficial
