#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Backup de Postgres con pg_dump -Fc y retención. Lo corre la tarea
  programada RansomwareShield-Backup; también se puede correr a mano.
  Restore: docs/runbooks/restore.md
#>
[CmdletBinding()]
param(
    [string]$DataDir = 'C:\ProgramData\RansomwareShieldServer',
    [string]$PgBin = 'C:\Program Files\PostgreSQL\18\bin',
    [int]$PgPort = 5432,
    [int]$RetentionDays = 14
)
$ErrorActionPreference = 'Stop'

$backupDir = Join-Path $DataDir 'backups'
New-Item -ItemType Directory -Force $backupDir | Out-Null
$ts = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
$out = Join-Path $backupDir "shield-$ts.dump"
$log = Join-Path $DataDir 'logs\backup.log'

$env:PGPASSWORD = ([System.IO.File]::ReadAllText((Join-Path $DataDir 'secrets\postgres_password'))).Trim()
try {
    & (Join-Path $PgBin 'pg_dump.exe') -h 127.0.0.1 -p $PgPort -U shield_owner -d shield -Fc -f "$out.tmp"
    if ($LASTEXITCODE -ne 0) { throw "pg_dump devolvió $LASTEXITCODE" }
    Move-Item "$out.tmp" $out -Force
    Add-Content $log "$(Get-Date -Format o) OK $out $((Get-Item $out).Length) bytes"
} catch {
    Remove-Item "$out.tmp" -ErrorAction SilentlyContinue
    Add-Content $log "$(Get-Date -Format o) FALLÓ $_"
    throw
} finally {
    Remove-Item Env:\PGPASSWORD -ErrorAction SilentlyContinue
}

Get-ChildItem $backupDir -Filter 'shield-*.dump' |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$RetentionDays) } |
    ForEach-Object { Remove-Item $_.FullName -Force; Add-Content $log "$(Get-Date -Format o) borrado por retención $($_.Name)" }
