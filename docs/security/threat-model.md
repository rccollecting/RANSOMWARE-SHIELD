# Modelo de amenazas: Ransomware Shield (MVP)

Fecha: 2026-12-08. Actualizado: 2026-12-09 (plano de control nativo en Windows Server, design §19). Cambio: `mvp-detect-and-isolate`. Dueño: CISO. Método: STRIDE por componente.

**En una línea**: el producto es un objetivo de alto valor. Quien controle el plano de control puede firmar políticas y comandos para toda la flota, así que la defensa no puede vivir solo en el servidor: los límites que más importan están embebidos en el binario del agente.

**Desde 2026-12-09**: el plano de control corre como servicios nativos en un Windows Server, sin contenedores. El aislamiento que daba compose (raíz de solo lectura, sin capacidades, redes internas) lo reemplazan cuentas virtuales por servicio, ACL por SID, firewall por servicio y el canal mTLS entre Caddy y la API. El host pasa a ser la frontera: un admin local del servidor equivale a CP-3 (ver HOST-1).

## Top 5 amenazas

| # | Amenaza | Impacto | Mitigación principal | Riesgo residual |
|---|---|---|---|---|
| 1 | Plano de control comprometido (o sesión de admin robada) apaga la protección en toda la flota: allowlistea el ransomware, sube umbrales, apaga el auto-aislamiento, activa el kill switch, libera hosts | Cifrado masivo sin respuesta | Cuatro ojos; guardrails en el agente; aviso por email fuera de banda; auditoría local en cada agente | **Alto** si cae el servidor: con la clave del tenant puede allowlistear un hash exacto o activar el kill switch sin salir de los límites |
| 2 | Plano de control comprometido aísla todos los hosts (DoS autoinfligido) | Empresa parada | Guardrails de umbrales y topes (no puede volver ruidosa la detección); break-glass offline con sobre de recuperación; runbook de compromiso | **Alto**: una orden `isolate` firmada es indistinguible de una legítima (mitiga C1: el agente exige evidencia local de nivel Medium) |
| 3 | Robo de credenciales o de sesión (phishing, fuerza bruta, XSS) | Puerta de entrada a 1 y 2 | TOTP para todos los roles, límite de intentos y bloqueo, cookie `__Host-` SameSite=Strict, re-auth TOTP, cuatro ojos, aviso fuera de banda | **Medio**: TOTP se puede phishear en tiempo real |
| 4 | Atacante con SYSTEM en el endpoint neutraliza el agente antes de cifrar | Ese host queda sin protección | Watchdog, DACL del servicio, WFP persistente, sesión ETW recreada, heartbeat perdido como señal del servidor, Defender como señal | **Alto**: sin PPL/ELAM, SYSTEM gana (límite aceptado del MVP) |
| 5 | Cadena de suministro: dependencia, acción de CI o clave de firma comprometida distribuye código malicioso como si fuera nuestro agente | Código como SYSTEM en todos los clientes | Acciones fijadas por SHA, Dependabot, `govulncheck`, `gosec`, `gitleaks`, `pnpm audit`, SBOM, clave de firma en token fuera de las máquinas de desarrollo, sin auto-update remoto | **Medio**: sin branch protection en el plan gratuito |

## Activación por entrega

Principio del CISO: "cada control viaja con la capacidad que protege". Entrega 1 es solo modo sombra: el agente observa y nunca aísla, mata ni contiene.

| Amenaza | Activa desde | Por qué |
|---|---|---|
| Top 1 y Top 2 (plataforma convertida en arma: apagar la protección o aislar la flota) | E2 | En E1 no hay acción de respuesta: una política maliciosa solo cambia lo que "habría" pasado. Controles de E2: cuatro ojos, guardrails de red, C1, aviso por email, C3, C5, rotación de claves |
| AG-4 (política firmada maliciosa), parcial | E1 (límites numéricos) y E2 (`mgmt_ips`, reducciones) | Los límites numéricos protegen la calidad de la detección ya en sombra |
| CP-2, CP-8, MOB-5 | E2 | Dependen de cuatro ojos, aviso por email y dispositivos móviles |
| CP-4 (auditoría), copia externa C5 | E2 | La auditoría base es E1; la copia externa protege cuando hay respuesta que reconstruir |
| Top 3, 4 y 5 (credenciales, SYSTEM en el endpoint, cadena de suministro) | E1 | No dependen de la capacidad de respuesta: TOTP, bloqueo, CI seguro, secretos por archivo, `SECURITY.md` |

En E1 allowlist y `protegido` los cambia una persona con TOTP y auditoría.

## Fronteras de confianza

```mermaid
flowchart LR
  subgraph TB1["TB1 Sitio del cliente"]
    AG["ShieldAgent + ShieldWatchdog (SYSTEM)"]
    ST[("bbolt: política, outbox, estado WFP")]
    CAN["Canarios"]
    ADM["Admin del cliente (GPO, Intune)"]
  end
  subgraph TB2["TB2 Usuarios"]
    BR["Navegador"]
    MOB["App Expo"]
  end
  subgraph TB3["TB3 Windows Server (servicios nativos, cuenta virtual por servicio)"]
    CAD["Caddy 80/443 (único fuera de loopback)"]
    API["api (127.0.0.1, solo mTLS de Caddy)"]
    ING["ingest"]
    WRK["worker"]
    NATS["NATS JetStream (loopback)"]
    PG[("Postgres con RLS (loopback)")]
    SEC[["C:\ProgramData\Shield\secrets: master key, CA emisora, claves de tenant (ACL por SID)"]]
    BKT["Tarea de backup (SYSTEM): pg_dump y secretos cifrados con age"]
    EVT["Event Log y registro de Seguridad"]
  end
  SADM["Admin del servidor (RDP o WinRM desde redes de administración)"]
  subgraph TB4["TB4 Terceros"]
    PUSH["FCM / APNs"]
    ABU["abuse.ch"]
    LLM["Anthropic API"]
    SMTP["Relay SMTP"]
  end
  subgraph TB5["TB5 Cadena de suministro"]
    GH["GitHub: repo y Actions"]
    DEPS["Módulos Go y paquetes npm"]
    SIGN["Token de firma OV/EV"]
  end
  subgraph TB6["TB6 Fuera de línea"]
    ROOT["CA raíz"]
    ENV["Sobre de recuperación (break-glass)"]
    BKP["Backup cifrado de secretos"]
  end
  AG --- ST
  AG --- CAN
  AG -- "wss 443, mTLS + JWT NATS" --> CAD
  BR -- "https 443, sesión + TOTP" --> CAD
  MOB -- "https 443, sesión + firma P-256" --> CAD
  CAD --> API
  CAD --> NATS
  NATS --> ING
  API --> PG
  ING --> PG
  WRK --> PG
  API --- SEC
  WRK --> PUSH
  WRK --> ABU
  WRK --> LLM
  WRK --> SMTP
  DEPS --> GH
  GH -- "MSI" --> SIGN
  SIGN -- "MSI firmado" --> ADM
  ADM -- "instala o actualiza" --> AG
  ROOT -. "firma la CA emisora" .-> SEC
  SEC --> BKT
  PG --> BKT
  BKT -. "copia cifrada" .-> BKP
  API --> EVT
  SADM -- "instala, actualiza, rota" --> SEC
  ENV -. "código break-glass" .-> AG
```

| Frontera | Qué cruza | Control principal |
|---|---|---|
| TB1 a TB3 | eventos, heartbeats, políticas, comandos | mTLS + JWT NATS; todo lo que baja va firmado (Ed25519) y pasa por guardrails |
| TB2 a TB3 | sesiones web y móviles, aprobaciones | contraseña + TOTP, cookie `__Host-`, CSRF, firma P-256 del dispositivo |
| TB3 a TB4 | push, feed, narrativa, emails | salida solamente; claves de API por archivo secreto; datos mínimos |
| TB5 a TB1 | instaladores | firma OV/EV; distribución por el admin del cliente; sin auto-update remoto |
| TB6 | raíz de confianza y recuperación | nunca en línea; se usa solo en el runbook |
| Admin del servidor a TB3 | instalación, upgrade, rotación, diagnóstico | RDP y WinRM solo desde redes de administración (o ninguno), cuentas nominales, auditoría en el registro de Seguridad; ver HOST-1 y HOST-4 |
| Dentro de TB3 (loopback) | tráfico entre Caddy, API, NATS y Postgres | loopback NO es frontera: mTLS de Caddy a la API, credenciales en NATS y Postgres, API de admin de Caddy apagada; ver HOST-6 |

## Leyenda

| Sigla | Significado |
|---|---|
| S, T, R, I, D, E | Suplantación, Manipulación, Repudio, Divulgación de información, Denegación de servicio, Elevación de privilegios |
| `D§n` | sección `n` de `openspec/changes/mvp-detect-and-isolate/design.md` |
| `capability/Requisito` | requisito de la spec `openspec/changes/mvp-detect-and-isolate/specs/<capability>/spec.md` |
| Residual | Bajo, Medio o Alto, después de aplicar la mitigación |

## STRIDE por componente

### Agente (endpoint)

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| AG-1 | S | El ransomware se esconde en un proceso permitido (inyección) o bajo un firmante amplio | Allowlist solo por SHA-256 o firmante verificado + ruta; el agente rechaza comodines e ítems sin hash ni firmante | D§4.3, D§18.2; risk-scoring/Allowlist; product-security/Guardrails del agente | Medio: la inyección en un proceso permitido evade (límite honesto) |
| AG-2 | T | SYSTEM mata los servicios, borra filtros WFP o corta la sesión ETW | Watchdog cruzado, DACL del servicio, reconciliación de WFP, `agent_tamper`, heartbeat perdido como señal del servidor | D§4.5, D§4.7; host-isolation/Resistencia a manipulación; endpoint-detection/Falla de un sensor | Alto: sin PPL/ELAM en el MVP |
| AG-3 | T | Manipulación de la política cacheada o del estado en disco | Firma y guardrails re-verificados al cargar; ACL de `ProgramData` | D§4.6, D§18.2 | Bajo |
| AG-4 | T | Política firmada maliciosa desde un servidor comprometido | Guardrails embebidos en el binario; rechazo completo, auditoría local y reporte | D§18.2; product-security/Guardrails del agente | Medio: lo que cae dentro de los límites pasa (hash exacto, kill switch) |
| AG-5 | R | Un admin local usa break-glass y lo niega | Auditoría local que se sube al reconectar | D§4.5 | Bajo |
| AG-6 | I | Robo de claves del agente (cert, nkey, secreto break-glass) | DPAPI de máquina, ACL, cert de 30 días, revocación | D§4.7, D§5.4 | Medio: SYSTEM lee DPAPI de máquina (TPM en fase posterior) |
| AG-7 | D | Canarios en carpetas sincronizadas: falsos Critical y señuelos replicados a otros equipos | No se colocan en OneDrive, Google Drive ni Dropbox; ubicación alternativa; retiro si la carpeta pasa a sincronizarse | D§4.2; endpoint-detection/Canarios fuera de carpetas sincronizadas | Bajo |
| AG-8 | D | El ransomware evita los canarios (cifrado parcial, intermitente o selectivo) | Varios sensores con corroboración: archivos, sabotaje, Defender, feed | D§4.2, D§4.3 | Medio |
| AG-9 | E | Un canal de actualización remota usado para ejecutar código como SYSTEM | No existe en el MVP: solo instalador firmado que distribuye el cliente | D§18.6; product-security/Sin actualización remota del agente | Bajo |
| AG-10 | E | Bug en el parser de sobres = ejecución como SYSTEM | Firma verificada sobre los bytes antes de interpretar el `payload`; `gosec` y `govulncheck` en CI | D§4.6, D§18.7 | Medio |

### Canal del agente

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| CH-1 | S | Un equipo ajeno se enrola con un token filtrado (CSV de lote) | Token de un solo uso, TTL 72 h, guardado como hash, revocable | D§5.4; agent-enrollment/Enrolamiento con token de un solo uso | Medio: el CSV queda en manos del admin del cliente |
| CH-2 | S | Servidor falso (DNS, MITM) | TLS + `SERVER_CA_PIN` opcional; todo lo que llega se verifica con la clave del tenant fijada al enrolar | D§2, D§4.6 | Bajo |
| CH-3 | T | Proxy con inspección TLS del cliente intercepta o rompe mTLS | Prerrequisito: salida 443 a `agents.<dominio>` sin inspección (regla de bypass) y DNS estable, en la guía de instalación | proposal/Dependencies; `docs/install.md` | Bajo si el cliente lo cumple |
| CH-4 | T, R | Replay de comandos o políticas | `seq` monotónico, vencimiento de 10 min, `tenant_id` y `target` en el payload firmado | D§4.6; host-isolation/Liberación firmada y break-glass; product-security/Guardrails del agente | Bajo |
| CH-5 | E | Un agente comprometido publica como otro agente u otro tenant | JWT con permisos solo sobre sus subjects, cuenta NATS por tenant, atribución por certificado | D§5.2; tenant-management/Atribución por credencial | Bajo |
| CH-6 | D | Un agente comprometido inunda el bus | `max_bytes` por tenant en `EVENTS`, dedupe por `Nats-Msg-Id` | D§5.2 | Medio: afecta solo a su tenant |

### Plano de control (API, NATS, Postgres)

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| CP-1 | S | Fuerza bruta o credential stuffing | TOTP para todos los roles, límite por IP y por cuenta, bloqueo temporal | D§7, D§18.4; tenant-management/Autenticación de usuarios | Bajo |
| CP-2 | S, E | Sesión de admin robada usada para reducir protección | Cookie `__Host-` SameSite=Strict, CSRF, re-auth TOTP, cuatro ojos, aviso fuera de banda | D§7, D§18.1, D§18.3; product-security/Cuatro ojos, Aviso fuera de banda | Medio: dos usuarios elegibles comprometidos pasan |
| CP-3 | T | RCE en el servidor: roba la clave del tenant y firma lo que quiera | Guardrails del agente; secretos por archivo; consola restringible por red; runbook de compromiso | D§18.2, D§18.4, D§18.5, D§18.9 | Alto (Top 1 y 2) |
| CP-4 | T, R | Borrado o edición de la auditoría | Append-only, cadena de hash, `REVOKE` y trigger; auditoría local en cada agente | D§5.3; incident-management/Auditoría inmutable | Medio: `shield_owner` o un RCE pueden reescribir (mitiga C5, E2) |
| CP-5 | I | Fuga entre tenants (bug de RLS, conexión reciclada) | RLS forzada, `set_config` local a la transacción, test RLS en CI | D§5.3; tenant-management/Aislamiento de datos por RLS | Bajo |
| CP-6 | I | Robo de `SHIELD_MASTER_KEY` o del directorio de secretos | Archivos con ACL por SID y sin herencia (Windows) o `0400` (alternativa Linux), nunca en variables ni en archivos de configuración; `shieldd` no arranca con una ACL amplia; BitLocker; backup cifrado con `age` fuera del servidor; rotación documentada; CA raíz offline. DPAPI de máquina descartado (D§19.4) | D§18.5, D§19.4; product-security/Secretos del plano de control; control-plane-deployment/Secretos del host con ACL restrictivas | Medio: un admin local o SYSTEM los lee igual (HOST-1) |
| CP-7 | D | Bloqueo de cuentas usado para dejar a los owners sin acceso en pleno ataque | Bloqueo temporal de 15 min, desbloqueo por otro owner | D§18.4; tenant-management/Autenticación de usuarios | Bajo |
| CP-8 | E | `platform_admin` comprometido (alta de tenants, kill switch global) | TOTP, auditoría de cada uso, aviso fuera de banda a todos los owners | D§7, D§18.3 | Medio |
| CP-9 | E | Postgres o NATS expuestos | Ambos escuchan solo en loopback (`pg_hba` loopback con `scram-sha-256`); bloqueo explícito en el firewall de Windows aunque cambie la config; el chequeo del despliegue prueba por la IP no loopback; NATS detrás de Caddy con mTLS; consola restringible por red | D§2, D§18.4, D§19.2; control-plane-deployment/PostgreSQL y NATS no alcanzables desde la red | Bajo |

### Host del plano de control (Windows Server)

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| HOST-1 | E | Compromiso de un admin local o de una cuenta de dominio con admin en el servidor: lee todos los secretos (la ACL no frena a Administrators), firma lo que quiera, apaga la auditoría | Servidor dedicado; pocos admins con cuentas nominales; RDP y WinRM solo desde redes de administración o VPN, con NLA; contraseña de admin local única (LAPS si está unido a un dominio); auditoría de inicios de sesión y de cambios de política; copia externa de la auditoría (C5) | D§19.7; control-plane-deployment/Endurecimiento del host | Alto: equivale a CP-3 (Top 1 y 2); lo frenan los guardrails del agente |
| HOST-2 | E | RCE en un servicio (por ejemplo `shield-api`) que escala a SYSTEM con `SeImpersonatePrivilege` (ataques tipo "potato") o abusa de su cuenta | Cuenta virtual por servicio; `sc.exe privs` sin `SeImpersonatePrivilege`; cada cuenta lee solo sus secretos (`shield-ingest` no lee la master key); salida bloqueada por firewall para api, ingest, nats y postgres; Defender activo | D§19.2, D§19.4 | Medio: `shield-api` tiene la master key y la CA emisora |
| HOST-3 | T, I | Deriva de ACL de secretos: una herramienta o un admin reactiva la herencia o da lectura a `Users` o `Everyone` | `shieldd` no arranca en producción con su archivo mal protegido; el chequeo del despliegue compara todos los archivos contra `secrets-acl.json`; SACL en `secrets` con eventos de acceso y de cambio de permisos | D§19.3, D§19.4; control-plane-deployment/Secretos del host con ACL restrictivas | Bajo |
| HOST-4 | S, E | RDP o WinRM expuestos a Internet: fuerza bruta, credenciales filtradas o vulnerabilidad del servicio | El instalador nunca los habilita; con `-AdminCidrs` restringe las reglas existentes; el chequeo informa cualquier regla de entrada extra; política de bloqueo de cuentas; parches al día | D§19.7; control-plane-deployment/Endurecimiento del host | Medio: depende de que el operador acote o apague RDP |
| HOST-5 | T | Binario reemplazado en disco (`shieldd.exe`, `caddy.exe`, `nats-server.exe`) | `Program Files` solo escribible por admins; SHA-256 contra `versions.json` al instalar y actualizar; el chequeo re-verifica hashes; Defender; auditoría de alta de servicios | D§19.7 | Bajo, salvo con HOST-1 |
| HOST-6 | S, E | Loopback compartido: un proceso local falsifica `X-Client-Cert-Sha256` o `X-Forwarded-For` contra la API, reconfigura Caddy por su API de admin o habla con NATS o Postgres | mTLS de Caddy a la API (la API rechaza todo lo demás); API de admin de Caddy apagada; NATS con JWT/nkey y Postgres con `scram-sha-256`; monitoreo de NATS solo en loopback | D§19.5; product-security/Canal autenticado entre el proxy y la API | Bajo |
| HOST-7 | D | Defender interfiere con PostgreSQL o NATS (rendimiento, bloqueo de archivos) y la tentación es excluir carpetas | Regla de producto: sin exclusiones; el chequeo marca no sano cualquier exclusión sobre rutas o binarios del producto; dimensionar el servidor para < 100 hosts | D§19.7 | Bajo |
| HOST-8 | R | Cambios en el host sin rastro (servicios, firewall, ACL de secretos, política de auditoría) | `auditpol` por GUID: alta de servicios, cambios de firewall y de la política, accesos y cambios de permisos en `secrets`; reenviar el registro de Seguridad a un colector externo (recomendado) | D§19.7; control-plane-deployment/Endurecimiento del host | Medio: un admin puede borrar el registro local (HOST-1) |
| HOST-9 | I | Backups legibles: dump o secretos en claro en disco o en la copia offsite | Tubería binaria `pg_dump` a `age` sin archivo intermedio; secretos por `tar.exe` a `age`; clave privada fuera del servidor; rol `shield_backup` con contraseña solo para SYSTEM | D§19.8; control-plane-deployment/Persistencia y backup | Bajo |
| HOST-10 | D | Reinicios por Windows Update o caída de un servicio dejan el servidor fuera de línea | Ventana de mantenimiento documentada; inicio automático y recuperación del SCM; los agentes encolan (outbox) y nunca dependen del servidor para detectar | D§19.2, D§19.7 | Bajo |

### Web

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| WEB-1 | S | Phishing de contraseña y TOTP en tiempo real | TOTP, cuatro ojos, aviso fuera de banda | D§7, D§18.1, D§18.3 | Medio (C4: passkeys antes de vender) |
| WEB-2 | T | XSS con datos que controla el atacante (nombres de proceso, rutas, narrativa) | React escapa por defecto; narrativa como texto escapado; nada de HTML crudo con datos de agentes; CSP por página con hashes de build y `strict-dynamic`, sin `unsafe-inline` ni `unsafe-eval`; el build falla ante manejadores inline | D§7, D§8, D§19.6; product-security/Consola con CSP estricta sin runtime de servidor | Bajo |
| WEB-3 | T | CSRF | SameSite=Strict + token CSRF en mutaciones | D§7 | Bajo |
| WEB-4 | E | IDOR o escalada de rol | La API Go decide permisos; Next.js nunca toca Postgres; RLS | D§5.3, D§7 | Bajo |

### Mobile

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| MOB-1 | S | Teléfono robado aprueba | Clave P-256 en hardware con biometría; revocación de dispositivo | D§7; mobile-approval/Registro y revocación de dispositivos | Bajo |
| MOB-2 | T, R | Replay o manipulación de una aprobación | Nonce de un solo uso, TTL 120 s, payload canónico firmado | D§7; mobile-approval/Challenge firmado y biometría | Bajo |
| MOB-3 | I | El push filtra datos del incidente | El push lleva solo `approval_id` y un texto genérico | D§7 | Bajo |
| MOB-4 | E | Fatiga de aprobaciones | Nada se aprueba desde la notificación; el detalle muestra host e impacto | D§7 | Medio |
| MOB-5 | S | Un servidor comprometido registra un dispositivo propio para aprobar | Registro con login + TOTP | D§7 | Bajo con C3 (aviso por email al registrar un dispositivo, E2) |

### CI y cadena de suministro

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| SC-1 | T | Acción de GitHub comprometida (tag movido) | Acciones fijadas por SHA; Dependabot las actualiza | D§18.7; product-security/Desarrollo seguro en CI | Bajo |
| SC-2 | T | Dependencia Go o npm vulnerable o maliciosa | `govulncheck`, `pnpm audit`, Dependabot, lockfiles | D§18.7; product-security/Desarrollo seguro en CI | Medio: un paquete malicioso nuevo no tiene CVE |
| SC-3 | I | Secreto commiteado | `gitleaks` (CLI) en CI; `.gitignore` | D§18.7; product-security/Desarrollo seguro en CI | Bajo |
| SC-4 | E | Un paso comprometido usa un `GITHUB_TOKEN` con escritura | `permissions: contents: read` por defecto; escritura solo en el job de release | D§18.7 | Bajo |
| SC-5 | T | Clave de firma de código robada: malware firmado como nuestro | Certificado OV/EV en token o HSM, nunca en máquinas de desarrollo | proposal/S2; D§18.6 | Medio |
| SC-6 | T | `ransim` termina dentro del agente o del instalador | Módulo y build tag aparte; test de arquitectura y lista de archivos del MSI en CI | D§18.8; product-security/Simulador ransim solo para laboratorio | Bajo |
| SC-7 | R | Push directo a `main` sin revisión: branch protection en repos privados exige plan pago [NV] | CI en cada PR; convención de PR | D§18.7 | Medio |

### Feed de threat intel (E2)

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| TI-1 | T | Feed envenenado con hashes de binarios legítimos (FP masivo) | La señal solo suma (tope 0.85: sola da High, nunca Critical); la allowlist la anula; feed vacío o corrupto se rechaza | D§6, D§10; threat-intel-feed/Coincidencia de hash como señal, Feed inválido | Bajo |
| TI-2 | T | Bundle manipulado en tránsito o en disco | Firma Ed25519 de plataforma, versión monotónica | D§6 | Bajo |
| TI-3 | I | `ABUSECH_AUTH_KEY` filtrada | Archivo secreto | D§18.5 | Bajo |
| TI-4 | D | Feed caído | Sigue la última versión; aviso a las 72 h | D§6; threat-intel-feed/Falla del feed | Bajo |
| TI-5 | Legal | Uso comercial sin licencia | `FEED_ENABLED=false`; confirmación escrita de abuse.ch/Spamhaus antes de habilitarlo en un tenant pago; fuente detrás de puerto y adaptador | D§6; proposal/Gates antes de vender | Bajo con el gate |

### Reporte con LLM (E2)

| ID | STRIDE | Amenaza | Mitigación | Dónde vive | Residual |
|---|---|---|---|---|---|
| LLM-1 | I | Datos del cliente al proveedor del LLM | Opt-in por tenant, apagado por defecto, lista blanca de campos; minimización según Ley 25.326 y DPA con cada cliente | D§8; incident-reporting/Narrativa LLM opt-in; proposal/S5 | Bajo |
| LLM-2 | T | Prompt injection por nombres de archivo o de proceso | `<untrusted_data>`, sin tools, salida con JSON Schema, hechos duros por plantilla | D§8 | Bajo |
| LLM-3 | R | Narrativa errónea tomada como hecho | Rotulada "Generado por IA"; los hechos los pone la plantilla | D§8 | Bajo |
| LLM-4 | I | `ANTHROPIC_API_KEY` filtrada | Archivo secreto | D§18.5 | Bajo |
| LLM-5 | D | LLM caído o lento | La plantilla sale siempre en <= 60 s | incident-reporting/Falla del LLM no bloquea el reporte | Bajo |

## Riesgos residuales aceptados

- **Servidor comprometido dentro de los límites** (Top 1 y 2): los guardrails frenan lo grosero (allowlist por ruta, umbrales absurdos, canarios apagados), no un hash exacto, un kill switch ni un `isolate`. Respuesta: runbook `docs/runbooks/platform-compromise.md` y re-enrolamiento.
- **SYSTEM en el endpoint** (Top 4): sin PPL/ELAM, un atacante con SYSTEM puede apagar el agente. Se detecta por heartbeat perdido, no se impide.
- **Aviso fuera de banda**: detecta una sesión secuestrada, no un servidor comprometido (que puede suprimir el email).
- **Admin local del servidor Windows** (HOST-1): sin el aislamiento de contenedores, quien tenga admin en el host tiene la plataforma. Se reduce la superficie (servidor dedicado, RDP acotado, cuentas nominales, auditoría) y se responde con el runbook de compromiso; no se impide.

## Decisiones del CISO (2026-12-08)

| # | Idea | Decisión | Detalle |
|---|---|---|---|
| C1 | El agente acepta `isolate` solo con evidencia local | **ADOPTADO, modificado** | El agente ejecuta `isolate` (y la contención parcial) solo si SU PROPIO score local llegó a Medium (>= 40) en las últimas 24 h. El aislamiento preventivo manual de un host sin evidencia local queda fuera del MVP (se usa el firewall del cliente). Por qué: un servidor comprometido no puede aislar una flota sana, y un analista igual puede actuar sobre un host con cualquier evidencia. Se revisa junto con C2 |
| C2 | Firma del aprobador verificada en el agente | **DIFERIDO a fase 2** | El formato del sobre firmado MUST soportar desde ya una lista de firmas (compatible hacia adelante). En el MVP viaja una sola firma, la del tenant |
| C3 | Aviso fuera de banda al registrar un dispositivo móvil | **ADOPTADO (E2)** | Email a todos los owners activos cuando se registra un dispositivo. Cierra MOB-5 |
| C4 | Passkeys (WebAuthn) para owner y approver | **DIFERIDO, gate antes de vender** | TOTP en el MVP. Passkeys para los roles owner y approver antes del primer cliente pago |
| C5 | Copia append-only de la auditoría fuera del servidor | **ADOPTADO (E2), gate antes de vender** | Bucket compatible con S3 con Object Lock, configurado por secretos `*_FILE`. Apagado por defecto en el piloto |

Adiciones del equipo de seguridad confirmadas como decisiones del CISO:

- Marcar un host `protegido` y agregar `mgmt_ips` cuentan como reducciones de protección (cuatro ojos).
- El agente rechaza `mgmt_ips` más amplias que /24 (IPv4) o /64 (IPv6).
- Cambiar el email de un owner avisa también a la dirección anterior.
- Los límites numéricos (High 60 a 85, Critical 85 a 98, topes, decaimiento) son valores INICIALES: se calibran en modo sombra antes de E2.
- Un tenant necesita dos aprobadores elegibles para reducir protección. El segundo puede ser el dueño del negocio o un operador del proveedor dado de alta como approver del tenant (no hay atajo por `platform_admin`).

## Decisiones del arquitecto y del CISO (2026-12-09, despliegue en Windows)

| Tema | Decisión | Por qué |
|---|---|---|
| Plataforma del servidor | Servicios nativos de Windows Server 2022/2025, cuenta virtual por servicio; compose en Linux queda como alternativa | Requisito del product owner; los contenedores Windows no corren las imágenes Linux y WSL2 es Linux (D§19.1) |
| Secretos en reposo | ACL por SID sin herencia + BitLocker; sin DPAPI | DPAPI de máquina no frena a nadie que la ACL no frene ya, ata el backup al hardware y complica la rotación de la master key (D§19.4) |
| Loopback | No es frontera: mTLS de Caddy a la API, API de admin de Caddy apagada | Cualquier proceso local llega a 127.0.0.1 (HOST-6) |
| Privilegios de servicio | Sin `SeImpersonatePrivilege` | Corta la escalada clásica de una cuenta de servicio a SYSTEM (HOST-2) |
| Consola | Export estático con CSP por hashes y `strict-dynamic`; sin Node en el servidor | Menos superficie y la CSP sigue estricta (D§19.6) |
| Defender | Siempre activo, sin exclusiones | Regla de producto (HOST-7) |
| RDP y WinRM | Nunca abiertos a Internet. RDP solo desde la IP o la red de administración del operador (o por VPN), con NLA y cuentas nominales; WinRM apagado salvo que se necesite. El instalador exige `-AdminCidrs` para acotar las reglas que existan y no abre ninguna | Un admin local es dueño de la plataforma (HOST-1, HOST-4); acotar el acceso es la mitigación que más reduce el riesgo residual |
| Backups del compose en Linux | En E1 solo `pg_dump` manual documentado; automatizarlo cuando un cliente use esa alternativa | La referencia es Windows (1.34c); no se invierte en la alternativa sin un cliente que la use |

## Cuándo actualizar este documento

- Cada cambio que cruce una frontera de confianza (TB1 a TB6) o agregue un tipo de sobre firmado.
- Antes del pentest y después de cada incidente de plataforma.
