# Política de seguridad

Si encontraste una vulnerabilidad, reportala **en privado** a `security@<dominio>`. No abras un issue público.

> `<dominio>` es un marcador: se reemplaza por el dominio real antes de publicar el producto.

## Cómo reportar

Incluí, si podés:

- Componente afectado (agente, plano de control, web, app móvil, instalador) y versión.
- Pasos para reproducir y el impacto que ves.
- Si necesitás cifrar el reporte, pedí la clave pública en el primer email.

## Qué podés esperar

| Etapa | Meta |
|---|---|
| Acuse de recibo | <= 3 días hábiles |
| Evaluación inicial y severidad | <= 10 días hábiles |
| Corrección crítica | <= 30 días |
| Corrección alta | <= 60 días |
| Media o baja | próxima versión |
| Divulgación coordinada | acordada con quien reporta; por defecto a los 90 días o al publicar la corrección |

Te avisamos el avance y te damos crédito en la nota de la versión, salvo que prefieras no aparecer.

## Versiones soportadas

| Versión | Soporte |
|---|---|
| Ninguna publicada todavía | El producto está en fase de especificación |
| Desde la primera versión | La última versión menor recibe todas las correcciones; la anterior, solo las críticas durante 90 días |

## Alcance

| Dentro | Fuera |
|---|---|
| Agente Windows e instalador | Ataques de denegación de servicio volumétricos |
| Plano de control (`shieldd`, NATS, Postgres, Caddy) tal como lo despliega `deploy/` | Ingeniería social y ataques físicos |
| Consola web y app móvil | Servicios de terceros (FCM, APNs, abuse.ch, Anthropic, relay SMTP) |
| Contratos y firmas (políticas, comandos, bundles) | Herramientas de laboratorio (`tools/ransim`, `lab/`) |

Probá solo contra tu propia instalación. Nunca accedas a datos de otro tenant ni de un cliente real.

## Puerto seguro

Texto pendiente de revisión legal (gate antes de vender, ver `openspec/changes/mvp-detect-and-isolate/proposal.md`).
