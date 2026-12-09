#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Restaura la base desde un backup de pg_dump -Fc. Detiene shieldd y Caddy,
  recrea la base 'shield' VACÍA y aplica el dump. Lo que haya en la base
  actual se pierde: hacé un backup antes si dudás.
  Guía: docs/runbooks/restore.md
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)] [string]$BackupFile,
    [string]$DataDir = 'C:\ProgramData\RansomwareShieldServer',
    [string]$InstallDir = 'C:\Program Files\RansomwareShieldServer',
    [string]$PgBin = 'C:\Program Files\PostgreSQL\18\bin',
    [int]$PgPort = 5432
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path $BackupFile)) { throw "No existe $BackupFile" }
if (-not $PSCmdlet.ShouldProcess('base shield', "Reemplazar con $BackupFile")) { return }

$env:PGPASSWORD = ([System.IO.File]::ReadAllText((Join-Path $DataDir 'secrets\postgres_password'))).Trim()
try {
    foreach ($s in @('ShieldCaddy', 'ShieldControlPlane')) { Stop-Service $s -ErrorAction SilentlyContinue }
    $common = @('-h', '127.0.0.1', '-p', "$PgPort", '-U', 'shield_owner')
    & (Join-Path $PgBin 'dropdb.exe') @common --if-exists --force shield
    if ($LASTEXITCODE -ne 0) { throw "dropdb falló" }
    & (Join-Path $PgBin 'createdb.exe') @common shield
    if ($LASTEXITCODE -ne 0) { throw "createdb falló" }
    & (Join-Path $PgBin 'pg_restore.exe') @common -d shield --no-owner --role=shield_owner --exit-on-error $BackupFile
    if ($LASTEXITCODE -ne 0) { throw "pg_restore falló" }
    # Re-aplica roles, GRANTs y migraciones nuevas si el binario es más reciente.
    & (Join-Path $InstallDir 'shieldd.exe') --env-file (Join-Path $DataDir 'shieldd.env') migrate
    if ($LASTEXITCODE -ne 0) { throw "shieldd migrate falló" }
} finally {
    Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
    Start-Service ShieldControlPlane
    Start-Service ShieldCaddy
}
Write-Host "Restore completo desde $BackupFile"
