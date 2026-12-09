# Delta for control-plane-deployment

## ADDED Requirements

### Requirement: Despliegue desde `.env.example` [E1] [Supuesto S1]

El plano de control MUST levantar con `docker compose` a partir de `.env.example` en un Linux limpio en < 30 min, siguiendo la guía.

#### Scenario: Instalación limpia

- GIVEN un Linux limpio con Docker y un dominio apuntando a él
- WHEN se copia `.env.example` a `.env`, se completa y se ejecuta compose
- THEN servidor, bus, base y proxy quedan sanos en < 30 min

#### Scenario: Variable obligatoria faltante

- GIVEN un `.env` sin una variable obligatoria
- WHEN se ejecuta compose
- THEN el servicio falla con un mensaje que nombra la variable

### Requirement: TLS en el proxy [E1]

Todo acceso externo MUST pasar por el proxy con TLS. El tráfico HTTP plano MUST NOT servir contenido.

#### Scenario: HTTP plano

- GIVEN el despliegue activo
- WHEN llega una solicitud HTTP sin TLS
- THEN se redirige o se rechaza

### Requirement: Secretos fuera del repositorio [E1]

`.env.example` MUST contener solo valores de ejemplo. Credenciales reales MUST NOT estar en el repositorio.

#### Scenario: Revisión

- GIVEN el repositorio
- WHEN se busca credenciales reales
- THEN no hay ninguna y `.env.example` solo tiene marcadores

### Requirement: Persistencia y backup de Postgres [E1]

Los datos MUST sobrevivir a `docker compose down` sin borrar volúmenes. Debe existir un backup documentado y un restore probado.

#### Scenario: Reinicio

- GIVEN datos cargados
- WHEN se ejecuta `down` y luego `up`
- THEN los datos siguen presentes

#### Scenario: Restore

- GIVEN un backup reciente y una base vacía
- WHEN se aplica el restore documentado
- THEN tenants, hosts e incidentes vuelven

### Requirement: Bus no disponible [E1]

Si el bus de mensajes no está disponible, la API MUST responder con error transitorio y los agentes MUST reintentar sin perder eventos.

#### Scenario: Caída del bus

- GIVEN el bus detenido
- WHEN un agente envía eventos
- THEN recibe error transitorio, conserva su cola y reenvía al volver el bus

### Requirement: Salud y guía en español [E1]

Cada servicio MUST exponer chequeo de salud. La guía de instalación, rollback y piloto MUST estar en español.

#### Scenario: Servicio caído

- GIVEN un servicio detenido
- WHEN se consulta el estado
- THEN el chequeo lo marca no sano
