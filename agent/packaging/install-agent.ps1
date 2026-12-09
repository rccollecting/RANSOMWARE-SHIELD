<#
.SYNOPSIS
  Instala el agente de Ransomware Shield (Entrega 1: solo modo sombra).

.DESCRIPTION
  Corre desde la carpeta del paquete (junto a shield-agent.exe y
  shield-watchdog.exe). Verifica que la consola esté elevada y ejecuta
  `shield-agent.exe install`, que copia los binarios a
  C:\Program Files\RansomwareShield, crea C:\ProgramData\RansomwareShield con
  ACL SYSTEM + Administrators, enrola contra el servidor y registra los
  servicios ShieldAgent y ShieldWatchdog.

  El token se pasa por la variable de entorno SHIELD_ENROLL_TOKEN del proceso
  hijo y no por la línea de comandos, para que no quede en la auditoría de
  creación de procesos (evento 4688) ni en la lista de procesos.

.PARAMETER ServerUrl
  URL de la consola, por ejemplo https://app.cliente.com

.PARAMETER Token
  Token de enrolamiento de un solo uso generado en la consola.

.PARAMETER ServerCaFile
  (Opcional) CA del servidor en PEM, para pilotos con certificado propio.

.PARAMETER CaPin
  (Opcional) Pin del certificado del servidor: sha256:<hex del SPKI>.

.EXAMPLE
  .\install-agent.ps1 -ServerUrl https://app.cliente.com -Token 7f3a...
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ServerUrl,
    [Parameter(Mandatory = $true)][string]$Token,
    [string]$ServerCaFile = "",
    [string]$CaPin = ""
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Este instalador requiere una consola de PowerShell elevada (Ejecutar como administrador)."
    exit 1
}

if (-not $ServerUrl.StartsWith("https://", [StringComparison]::OrdinalIgnoreCase)) {
    Write-Error "ServerUrl debe empezar con https://"
    exit 1
}

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$agent = Join-Path $here "shield-agent.exe"
foreach ($exe in @("shield-agent.exe", "shield-watchdog.exe")) {
    if (-not (Test-Path (Join-Path $here $exe))) {
        Write-Error "Falta $exe junto a install-agent.ps1 ($here)."
        exit 1
    }
}

$installArgs = @("install", "--server-url", $ServerUrl)
if ($ServerCaFile -ne "") {
    $caPath = (Resolve-Path $ServerCaFile).Path
    $installArgs += @("--server-ca-file", $caPath)
}
if ($CaPin -ne "") {
    $installArgs += @("--ca-pin", $CaPin)
}

$env:SHIELD_ENROLL_TOKEN = $Token
# shield-agent.exe escribe su progreso en stderr. Con "Stop", PowerShell 5.1
# corta el script en la primera línea si la salida está redirigida (RMM,
# 2>&1): durante la llamada se usa "Continue" y se decide por el exit code.
$ErrorActionPreference = "Continue"
try {
    & $agent @installArgs
    $code = $LASTEXITCODE
}
finally {
    Remove-Item Env:\SHIELD_ENROLL_TOKEN -ErrorAction SilentlyContinue
    $ErrorActionPreference = "Stop"
}

if ($code -ne 0) {
    Write-Error "La instalación falló (código $code). Ver C:\ProgramData\RansomwareShield\logs\install.log"
    exit $code
}

& (Join-Path "$env:ProgramFiles\RansomwareShield" "shield-agent.exe") status
exit 0
