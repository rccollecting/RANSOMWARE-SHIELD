# Delta for risk-scoring

## ADDED Requirements

### Requirement: Score local por host [E1]

El agente MUST calcular un score de 0 a 100 por host combinando señales como severidad x confianza (noisy-OR) con decaimiento en el tiempo. El cálculo MUST ser local.

#### Scenario: Señales independientes se combinan

- GIVEN dos señales de confianza media sin canario
- WHEN ambas ocurren dentro de la ventana de decaimiento
- THEN el score resultante es mayor que el de cada señal sola y no supera 100

#### Scenario: Decaimiento

- GIVEN un host con score elevado y sin nuevas señales
- WHEN pasa el tiempo de decaimiento de la política
- THEN el score baja progresivamente

### Requirement: Umbrales [E1]

High MUST ser 70 a 89 y Critical MUST ser 90 a 100. Los umbrales inferiores SHOULD ser configurables por política.

#### Scenario: Cruce de umbral

- GIVEN un host con score 85
- WHEN una señal lo lleva a 92
- THEN el host pasa de High a Critical y se registra el cambio

### Requirement: Corroboración por familias de señal [E1]

El score MUST contar familias de señal, no tipos: `file_activity`, `ransom_note`, `sabotage`, `defender`, `intel`, `tamper` y `canary`. Critical MUST requerir al menos 2 familias distintas con aporte, o un canario. Una sola familia MUST quedar como máximo en High, sin importar cuántos tipos o señales acumule.

#### Scenario: Build con renombres masivos

- GIVEN una compilación o sincronización que emite escritura masiva y ráfaga de extensión desde el mismo proceso
- WHEN se acumulan señales de ambos tipos en la ventana
- THEN el score no pasa de High y no se registra un Critical

#### Scenario: Actividad de archivos corroborada

- GIVEN escritura masiva y ráfaga de extensión sostenidas
- WHEN aparece una nota de rescate o un comando de borrado de copias sombra
- THEN el score llega a Critical porque hay dos familias distintas

### Requirement: Niveles nombrados [E1]

El score MUST mapearse a niveles nombrados: Low (< 40), Medium (40 a 69), High (70 a 89) y Critical (90 a 100). Medium MUST NOT disparar ninguna acción por sí mismo. Medium MUST quedar definido desde 40 como constante embebida en el agente, que la política no puede mover; High y Critical siguen configurables dentro de los límites de `product-security`. El agente MUST registrar el score máximo local de las últimas 24 h, que usa la regla "Aislamiento solo con evidencia local" de `host-isolation` [E2].

#### Scenario: Score de 45

- GIVEN un host cuyo score local llega a 45
- WHEN se calcula el nivel
- THEN el nivel es Medium, no se emite acción y el máximo local queda registrado

#### Scenario: Política que sube High

- GIVEN una política válida con High en 80
- WHEN el agente la aplica
- THEN Medium sigue siendo 40 a 69 para la regla de evidencia local, sin cambio

### Requirement: Canario fuera de allowlist es Critical [E1]

Un canario tocado por un proceso fuera de la allowlist MUST llevar el score a 100.

#### Scenario: Canario tocado

- GIVEN un host con score 0
- WHEN un proceso no allowlisted toca un canario
- THEN el score es 100 en <= 2 s (p95) desde el toque

### Requirement: Allowlist [E1]

La política MUST permitir allowlist por proceso (hash o ruta firmada) y por tenant. Un proceso allowlisted MUST NOT sumar al score.

#### Scenario: Backup legítimo

- GIVEN el agente de backup del cliente en la allowlist
- WHEN genera escrituras masivas
- THEN el score del host no cambia por ese proceso

### Requirement: Modo sombra por defecto [E1] [Supuesto S3]

Todo agente MUST iniciar en modo sombra. En sombra, el agente MUST registrar qué habría hecho (incluido "habría aislado") y MUST NOT ejecutar acciones de respuesta.

#### Scenario: Critical en sombra

- GIVEN un agente en modo sombra
- WHEN el score llega a Critical
- THEN se registra "habría aislado" con score, señales y hora, y el host sigue con red normal

### Requirement: Calibración en piloto [E1]

Al cerrar la calibración, el piloto MUST producir <= 1 Critical falso por 100 hosts por semana.

#### Scenario: Medición semanal

- GIVEN 100 hosts en sombra tras la calibración
- WHEN se revisa una semana de incidentes Critical
- THEN los clasificados como falso positivo son <= 1

### Requirement: Política versionada y cacheada [E1]

El agente MUST aplicar la última política recibida y MUST cachearla localmente. Sin red, MUST seguir rigiendo la política cacheada.

#### Scenario: Servidor inalcanzable

- GIVEN un agente con política v7 cacheada
- WHEN pierde conexión con el servidor
- THEN sigue puntuando y decidiendo con v7

#### Scenario: Política vieja al reconectar

- GIVEN un agente con v7 y un servidor con v9
- WHEN el agente se reconecta
- THEN descarga v9, la valida y reporta la versión aplicada

#### Scenario: Política corrupta

- GIVEN una política con firma o formato inválido
- WHEN el agente la recibe
- THEN la rechaza, conserva la vigente y reporta el error
