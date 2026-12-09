# ransim: simulador de cifrado para laboratorio

Herramienta **solo de laboratorio** para medir la detección del agente (design §14 y §18.8). Nunca va en el instalador ni en un release, y ningún módulo del producto puede depender de ella (lo controla el CI).

## Guardas

Si falta cualquiera, `ransim` sale sin tocar nada:

- Existe el archivo `C:\ransim-lab.marker`.
- La variable `RANSIM_LAB=1`.
- Trabaja solo dentro de `C:\ransim\` y rechaza enlaces o junctions que salgan de ahí.
- Solo cifra archivos que **generó él mismo** (los lista en `C:\ransim\.ransim-manifest.json`).

Cifra con AES-CTR y una clave conocida, así que `ransim restore` revierte todo y verifica el hash de cada archivo.

## Uso (en una VM de laboratorio con el agente instalado)

```powershell
cd tools\ransim
go build -tags ransimlab -o ransim.exe .
New-Item C:\ransim-lab.marker -ItemType File
$env:RANSIM_LAB = "1"
.\ransim.exe generate --files 400 --folders 8
.\ransim.exe run --speed fast     # o slow
.\ransim.exe restore
.\ransim.exe clean
```

`run` escribe cada archivo cifrado como `*.ransim`, borra el original y deja una nota con el mismo nombre en cada carpeta. Eso dispara `mass_file_modification`, `extension_change_burst` y `ransom_note_created`. En la consola tiene que aparecer un incidente **Critical en sombra** ("habría aislado").

## Fuera de alcance a propósito

- No borra shadow copies ni corre `bcdedit` o `wbadmin`. Para probar esas señales, hacelo a mano en una VM con checkpoint y volvé al checkpoint después.
- No toca los canarios del agente (están fuera de `C:\ransim\`). Para probar el disparo por canario, modificá a mano un `!0*` de la VM de laboratorio.
