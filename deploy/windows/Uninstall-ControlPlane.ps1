#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Quita los servicios del plano de control. Por defecto CONSERVA los datos
  (base, secretos, backups) en C:\ProgramData\RansomwareShieldServer.
  Con -RemoveData los borra: no se puede deshacer.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$InstallDir = 'C:\Program Files\RansomwareShieldServer',
    [string]$DataDir = 'C:\ProgramData\RansomwareShieldServer',
    [string]$PgBin = 'C:\Program Files\PostgreSQL\18\bin',
    [switch]$RemoveData
)
$ErrorActionPreference = 'Stop'

foreach ($name in @('ShieldCaddy', 'ShieldControlPlane')) {
    $s = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($s) {
        if ($s.Status -ne 'Stopped') { Stop-Service $name -Force }
        & sc.exe delete $name | Out-Null
        Write-Host "Servicio $name quitado"
    }
}
if (Get-Service -Name 'ShieldPostgres' -ErrorAction SilentlyContinue) {
    Stop-Service ShieldPostgres -Force
    & (Join-Path $PgBin 'pg_ctl.exe') unregister -N ShieldPostgres | Out-Null
    Write-Host "Servicio ShieldPostgres quitado"
}
Unregister-ScheduledTask -TaskName 'RansomwareShield-Backup' -Confirm:$false -ErrorAction SilentlyContinue
Remove-NetFirewallRule -Name 'RansomwareShield-HTTPS' -ErrorAction SilentlyContinue
if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }

if ($RemoveData) {
    if ($PSCmdlet.ShouldProcess($DataDir, 'Borrar base, secretos y backups (irreversible)')) {
        Remove-Item $DataDir -Recurse -Force
        Write-Host "Datos borrados: $DataDir"
    }
} else {
    Write-Host "Datos conservados en $DataDir (base, secretos y backups)."
}
