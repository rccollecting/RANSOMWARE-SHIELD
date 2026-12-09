# Funciones compartidas por los scripts de despliegue en Windows Server.
# Guía: docs/runbooks/deploy-windows.md

Set-StrictMode -Version Latest

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Este script se corre como Administrador."
    }
}

# Deja una carpeta accesible solo para SYSTEM y Administrators (sin herencia).
function Set-RestrictedAcl([string]$Path, [string[]]$ExtraModify = @()) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    foreach ($who in @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators')) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($who, 'FullControl', $inherit, $prop, 'Allow')))
    }
    foreach ($who in $ExtraModify) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($who, 'Modify', $inherit, $prop, 'Allow')))
    }
    Set-Acl -Path $Path -AclObject $acl
}

function New-RandomSecret([int]$Bytes = 32) {
    $buf = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($buf)
    $rng.Dispose()
    return [Convert]::ToBase64String($buf)
}

# Escribe texto sin BOM ni salto final (los secretos se leen tal cual).
function Write-SecretFile([string]$Path, [string]$Value) {
    [System.IO.File]::WriteAllText($Path, $Value, (New-Object System.Text.UTF8Encoding($false)))
}

function Write-Utf8File([string]$Path, [string]$Value) {
    [System.IO.File]::WriteAllText($Path, $Value, (New-Object System.Text.UTF8Encoding($false)))
}

function Read-SecretFile([string]$Path) {
    return ([System.IO.File]::ReadAllText($Path)).Trim()
}

# Corre un ejecutable y falla con su salida si devuelve error.
function Invoke-Native([string]$Exe, [string[]]$Arguments, [hashtable]$Env = @{}) {
    $saved = @{}
    foreach ($k in $Env.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $Env[$k]) }
    try {
        $out = & $Exe @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
    }
    if ($code -ne 0) {
        throw "Falló: $Exe $($Arguments -join ' ') (código $code)`n$($out | Out-String)"
    }
    return $out
}

# Descarga Caddy para Windows desde el release oficial y verifica el SHA-512.
function Get-CaddyRelease([string]$DestDir) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/caddyserver/caddy/releases/latest' -UseBasicParsing -Headers @{ 'User-Agent' = 'ransomware-shield-installer' }
    $zipAsset = $rel.assets | Where-Object { $_.name -match '_windows_amd64\.zip$' } | Select-Object -First 1
    $sumAsset = $rel.assets | Where-Object { $_.name -match 'checksums\.txt$' } | Select-Object -First 1
    if (-not $zipAsset -or -not $sumAsset) { throw "No encontré el zip de Windows de Caddy en el release $($rel.tag_name)." }
    $tmp = Join-Path $env:TEMP ("caddy-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Force $tmp | Out-Null
    $zip = Join-Path $tmp $zipAsset.name
    Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $zip -UseBasicParsing
    $sums = (Invoke-WebRequest -Uri $sumAsset.browser_download_url -UseBasicParsing).Content
    if ($sums -is [byte[]]) { $sums = [System.Text.Encoding]::UTF8.GetString($sums) }
    $line = ($sums -split "`n") | Where-Object { $_ -match [regex]::Escape($zipAsset.name) } | Select-Object -First 1
    if (-not $line) { throw "El archivo de checksums de Caddy no lista $($zipAsset.name)." }
    $expected = ($line -split '\s+')[0].ToLower()
    $actual = (Get-FileHash $zip -Algorithm SHA512).Hash.ToLower()
    if ($expected -ne $actual) { throw "SHA-512 de Caddy no coincide: esperado $expected, obtenido $actual." }
    Expand-Archive -Path $zip -DestinationPath $tmp -Force
    New-Item -ItemType Directory -Force $DestDir | Out-Null
    Copy-Item (Join-Path $tmp 'caddy.exe') (Join-Path $DestDir 'caddy.exe') -Force
    Remove-Item $tmp -Recurse -Force
    Write-Host "Caddy $($rel.tag_name) verificado (SHA-512) e instalado en $DestDir"
}

function Wait-HttpOk([string]$Url, [int]$TimeoutSeconds = 60) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 5
            if ($r.StatusCode -eq 200) { return $true }
        } catch { Start-Sleep -Seconds 2 }
    }
    return $false
}

Export-ModuleMember -Function *
