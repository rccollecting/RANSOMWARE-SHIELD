#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Instala el plano de control de Ransomware Shield en Windows Server (nativo).

.DESCRIPTION
  Deja corriendo como servicios de Windows:
    - ShieldPostgres       PostgreSQL (solo escucha en 127.0.0.1)
    - ShieldControlPlane   shieldd all (API + worker)
    - ShieldCaddy          Caddy: TLS, consola web, mTLS de agentes
  y una tarea programada de backup diario.

  Es idempotente: si algo ya existe, lo reutiliza (no regenera secretos ni
  vuelve a crear la base). Guía completa: docs/runbooks/deploy-windows.md

.EXAMPLE
  .\Install-ControlPlane.ps1 -AppDomain app.miempresa.com -AgentsDomain agents.miempresa.com `
     -AcmeEmail infra@miempresa.com -PublicIPs 203.0.113.10 `
     -PlatformAdminEmail admin@miempresa.com -TenantName "Mi Empresa" -OwnerEmail owner@miempresa.com

.EXAMPLE
  # Piloto en la LAN sin dominio público: TLS interno de Caddy, agentes en el puerto 8443.
  .\Install-ControlPlane.ps1 -AppDomain srv-shield -AgentsDomain srv-shield:8443 -TlsIssuer internal `
     -PublicIPs 192.168.1.90 -AdminAllowedCidrs "192.168.1.0/24 127.0.0.1/32 ::1/128" `
     -PlatformAdminEmail admin@miempresa.com -TenantName "Mi Empresa" -OwnerEmail owner@miempresa.com
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$AppDomain,
    [Parameter(Mandatory)] [string]$AgentsDomain,
    [string]$AcmeEmail = '',
    [Parameter(Mandatory)] [string[]]$PublicIPs,
    [ValidateSet('acme', 'internal')] [string]$TlsIssuer = 'acme',
    [string]$AdminAllowedCidrs = '0.0.0.0/0 ::/0',
    [Parameter(Mandatory)] [string]$PlatformAdminEmail,
    [string]$TenantName,
    [string]$OwnerEmail,
    # Instalación desatendida: archivos con las contraseñas iniciales. El
    # script solo los lee: borralos después del primer login. Sin ellos, el
    # script las pide por teclado.
    [string]$PlatformAdminPasswordFile = '',
    [string]$OwnerPasswordFile = '',
    [string]$PgBin = 'C:\Program Files\PostgreSQL\18\bin',
    [int]$PgPort = 5432,
    [string]$ShielddExe = (Join-Path $PSScriptRoot '..\..\server\bin\shieldd.exe'),
    [string]$WebDir = (Join-Path $PSScriptRoot '..\..\web\out'),
    [string]$CaddyExe = '',
    [string]$InstallDir = 'C:\Program Files\RansomwareShieldServer',
    [string]$DataDir = 'C:\ProgramData\RansomwareShieldServer',
    [int]$HeartbeatSeconds = 15,
    [string]$BackupTime = '03:15',
    [int]$BackupRetentionDays = 14,
    [switch]$SkipFirewall
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ShieldDeploy.psm1') -Force
Assert-Admin

if (($TenantName -and -not $OwnerEmail) -or ($OwnerEmail -and -not $TenantName)) {
    throw "TenantName y OwnerEmail van juntos (primer tenant con su owner)."
}
if ($TlsIssuer -eq 'acme' -and -not $AcmeEmail) { throw "Con -TlsIssuer acme hace falta -AcmeEmail." }
if (-not $AcmeEmail) { $AcmeEmail = 'noreply@invalid.invalid' }  # Caddy lo exige; con TLS interno no se usa

# Puertos que escucha Caddy: 80 (redirección y ACME), 443 y los que traigan los dominios.
$listenPorts = @(80, 443)
foreach ($d in @($AppDomain, $AgentsDomain)) {
    if ($d -match ':(\d+)$') { $listenPorts += [int]$Matches[1] }
}
$listenPorts = $listenPorts | Sort-Object -Unique

$secretsDir = Join-Path $DataDir 'secrets'
$pgData = Join-Path $DataDir 'pgdata'
$logsDir = Join-Path $DataDir 'logs'
$caddyDir = Join-Path $DataDir 'caddy'
$backupDir = Join-Path $DataDir 'backups'
$offlineRoot = Join-Path $DataDir 'offline-root'
$envFile = Join-Path $DataDir 'shieldd.env'
$shieldd = Join-Path $InstallDir 'shieldd.exe'

# ── 1. Prerrequisitos ────────────────────────────────────────────────
Write-Step "Verificando prerrequisitos"
foreach ($f in @((Join-Path $PgBin 'initdb.exe'), (Join-Path $PgBin 'pg_ctl.exe'), (Join-Path $PgBin 'psql.exe'), $ShielddExe)) {
    if (-not (Test-Path $f)) { throw "No encuentro $f. Ver la sección de prerrequisitos de la guía." }
}
if (-not (Test-Path (Join-Path $WebDir 'index.html'))) { throw "No encuentro la consola web compilada en $WebDir (pnpm --filter web build)." }
$null = Invoke-Native (Join-Path $PgBin 'postgres.exe') @('--version')

# ── 2. Carpetas y permisos ───────────────────────────────────────────
Write-Step "Creando carpetas con permisos restringidos"
foreach ($d in @($InstallDir, $DataDir, $secretsDir, $logsDir, $caddyDir, $backupDir)) {
    New-Item -ItemType Directory -Force $d | Out-Null
}
Set-RestrictedAcl $DataDir
Set-RestrictedAcl $secretsDir

# ── 3. Secretos (solo se generan si no existen) ──────────────────────
Write-Step "Secretos"
$secretFiles = @{
    'postgres_password' = { New-RandomSecret 32 }
    'db_app_password'   = { New-RandomSecret 32 }
    'master_key'        = { New-RandomSecret 32 }
}
foreach ($name in $secretFiles.Keys) {
    $p = Join-Path $secretsDir $name
    if (Test-Path $p) { Write-Host "  $name ya existe: se reutiliza" }
    else { Write-SecretFile $p (& $secretFiles[$name]); Write-Host "  $name generado" }
}

# ── 4. PostgreSQL ────────────────────────────────────────────────────
Write-Step "PostgreSQL"
$pgSvc = Get-Service -Name 'ShieldPostgres' -ErrorAction SilentlyContinue
if (-not (Test-Path (Join-Path $pgData 'PG_VERSION'))) {
    New-Item -ItemType Directory -Force $pgData | Out-Null
    # initdb corre como administrador con un token restringido (el grupo
    # Administradores queda solo para denegar): la cuenta que instala necesita
    # permiso explícito mientras dura initdb. Después se saca.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    Set-RestrictedAcl $pgData @('NT AUTHORITY\NETWORK SERVICE', $me)
    $pwDir = Join-Path $DataDir ('tmp-initdb-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Force $pwDir | Out-Null
    Set-RestrictedAcl $pwDir @($me)
    $pwCopy = Join-Path $pwDir 'pw'
    Copy-Item (Join-Path $secretsDir 'postgres_password') $pwCopy
    try {
        Invoke-Native (Join-Path $PgBin 'initdb.exe') @('-D', $pgData, '-U', 'shield_owner', '-A', 'scram-sha-256',
            "--pwfile=$pwCopy", '-E', 'UTF8', '--locale=C', '--no-instructions') | Out-Null
    } finally {
        Remove-Item $pwDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Set-RestrictedAcl $pgData @('NT AUTHORITY\NETWORK SERVICE')
    $conf = Join-Path $pgData 'postgresql.conf'
    Add-Content -Path $conf -Encoding ASCII -Value @(
        '', '# Ransomware Shield', "listen_addresses = '127.0.0.1'", "port = $PgPort",
        "password_encryption = 'scram-sha-256'", 'logging_collector = on', "log_directory = 'log'"
    )
    Write-Host "  cluster creado en $pgData"
}
if (-not $pgSvc) {
    Invoke-Native (Join-Path $PgBin 'pg_ctl.exe') @('register', '-N', 'ShieldPostgres', '-D', $pgData, '-S', 'auto', '-U', 'NT AUTHORITY\NetworkService', '-w') | Out-Null
    Write-Host "  servicio ShieldPostgres registrado"
}
Start-Service ShieldPostgres
$pgEnv = @{ 'PGPASSWORD' = (Read-SecretFile (Join-Path $secretsDir 'postgres_password')) }
$exists = Invoke-Native (Join-Path $PgBin 'psql.exe') @('-h', '127.0.0.1', '-p', "$PgPort", '-U', 'shield_owner', '-d', 'postgres', '-tAc', "SELECT 1 FROM pg_database WHERE datname='shield'") $pgEnv
if (-not ("$exists".Trim() -eq '1')) {
    Invoke-Native (Join-Path $PgBin 'createdb.exe') @('-h', '127.0.0.1', '-p', "$PgPort", '-U', 'shield_owner', 'shield') $pgEnv | Out-Null
    Write-Host "  base 'shield' creada"
}

# ── 5. shieldd ───────────────────────────────────────────────────────
Write-Step "shieldd"
$cp = Get-Service -Name 'ShieldControlPlane' -ErrorAction SilentlyContinue
# -Force: ShieldCaddy depende de este servicio y se para con él (se vuelve a
# arrancar en el paso de Caddy).
if ($cp -and $cp.Status -eq 'Running') { Stop-Service ShieldControlPlane -Force }
Copy-Item $ShielddExe $shieldd -Force

$envLines = @(
    '# Configuración de shieldd (sin secretos: van por *_FILE). Generado por Install-ControlPlane.ps1',
    'SHIELD_ENV=production',
    'SHIELD_DB_HOST=127.0.0.1',
    "SHIELD_DB_PORT=$PgPort",
    'SHIELD_DB_NAME=shield',
    'SHIELD_DB_OWNER_USER=shield_owner',
    'SHIELD_DB_SSLMODE=disable',
    "POSTGRES_PASSWORD_FILE=$(Join-Path $secretsDir 'postgres_password')",
    "SHIELD_DB_APP_PASSWORD_FILE=$(Join-Path $secretsDir 'db_app_password')",
    "SHIELD_MASTER_KEY_FILE=$(Join-Path $secretsDir 'master_key')",
    "SHIELD_SECRETS_DIR=$secretsDir",
    "SHIELD_APP_DOMAIN=$AppDomain",
    "SHIELD_AGENTS_DOMAIN=$AgentsDomain",
    "SHIELD_PUBLIC_IPS=$($PublicIPs -join ',')",
    "SHIELD_HEARTBEAT_SECONDS=$HeartbeatSeconds",
    'SHIELD_API_LISTEN=127.0.0.1:8080',
    'SHIELD_AGENT_LISTEN=127.0.0.1:8081',
    'SHIELD_AGENT_AUTH_MODE=proxy-header',
    'SHIELD_TRUSTED_PROXY_CIDRS=127.0.0.1/32,::1/128',
    "SHIELD_LOG_FILE=$(Join-Path $logsDir 'shieldd.log')",
    'FEED_ENABLED=false',
    'LLM_ENABLED=false'
)
Write-Utf8File $envFile (($envLines -join "`r`n") + "`r`n")

Invoke-Native $shieldd @('--env-file', $envFile, 'migrate') | Write-Host

if (-not (Test-Path (Join-Path $secretsDir 'agents_ca.pem'))) {
    New-Item -ItemType Directory -Force $offlineRoot | Out-Null
    Set-RestrictedAcl $offlineRoot
    Invoke-Native $shieldd @('--env-file', $envFile, 'pki', 'init', '--export-root-dir', $offlineRoot) | Write-Host
    Write-Warning "La clave de la CA raíz quedó en $offlineRoot. Movela a un medio externo y borrala del servidor (docs/runbooks/secrets.md)."
} else {
    Write-Host "  PKI ya inicializada: se reutiliza"
}

# Bootstrap: platform_admin y (opcional) primer tenant. Las contraseñas se
# piden acá y viajan por archivo temporal con ACL restringida, nunca por argumento.
$bootMarker = Join-Path $DataDir 'bootstrap.done'
if (-not (Test-Path $bootMarker)) {
    $tmpDir = Join-Path $DataDir ('tmp-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Force $tmpDir | Out-Null
    Set-RestrictedAcl $tmpDir
    try {
        function Read-NewPassword([string]$Who) {
            while ($true) {
                $a = Read-Host "Contraseña para $Who (mínimo 12 caracteres)" -AsSecureString
                $b = Read-Host "Repetila" -AsSecureString
                $pa = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($a))
                $pb = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($b))
                if ($pa.Length -lt 12) { Write-Warning "Muy corta."; continue }
                if ($pa -ne $pb) { Write-Warning "No coinciden."; continue }
                return $pa
            }
        }
        function Get-InitialPassword([string]$File, [string]$Who) {
            if ($File) {
                $p = Read-SecretFile $File
                if ($p.Length -lt 12) { throw "La contraseña de $File tiene menos de 12 caracteres." }
                return $p
            }
            return (Read-NewPassword $Who)
        }
        $adminPwFile = Join-Path $tmpDir 'admin'
        Write-SecretFile $adminPwFile (Get-InitialPassword $PlatformAdminPasswordFile $PlatformAdminEmail)
        $bootArgs = @('--env-file', $envFile, 'bootstrap', '--platform-admin-email', $PlatformAdminEmail, '--platform-admin-password-file', $adminPwFile)
        if ($TenantName) {
            $ownerPwFile = Join-Path $tmpDir 'owner'
            Write-SecretFile $ownerPwFile (Get-InitialPassword $OwnerPasswordFile $OwnerEmail)
            $bootArgs += @('--tenant-name', $TenantName, '--owner-email', $OwnerEmail, '--owner-password-file', $ownerPwFile)
        }
        Invoke-Native $shieldd $bootArgs | Write-Host
        Write-Utf8File $bootMarker (Get-Date -Format o)
    } finally {
        Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
} else {
    Write-Host "  bootstrap ya hecho: se saltea"
}

if (-not $cp) {
    Invoke-Native $shieldd @('--env-file', $envFile, 'service', 'install') | Write-Host
}
Start-Service ShieldControlPlane
if (-not (Wait-HttpOk 'http://127.0.0.1:8080/api/v1/healthz' 60)) { throw "shieldd no respondió /api/v1/healthz. Revisá $logsDir." }
Write-Host "  shieldd sano"

# ── 6. Consola web y Caddy ───────────────────────────────────────────
Write-Step "Consola web y Caddy"
$webDest = Join-Path $InstallDir 'web'
if (Test-Path $webDest) { Remove-Item $webDest -Recurse -Force }
Copy-Item $WebDir $webDest -Recurse

$caddySvc = Get-Service -Name 'ShieldCaddy' -ErrorAction SilentlyContinue
if ($caddySvc -and $caddySvc.Status -eq 'Running') { Stop-Service ShieldCaddy }
$caddyBin = Join-Path $InstallDir 'caddy.exe'
if ($CaddyExe) { Copy-Item $CaddyExe $caddyBin -Force }
elseif (-not (Test-Path $caddyBin)) { Get-CaddyRelease $InstallDir }

Copy-Item (Join-Path $PSScriptRoot '..\caddy\Caddyfile') (Join-Path $caddyDir 'Caddyfile') -Force
$caddyEnv = @(
    "SHIELD_APP_DOMAIN=$AppDomain",
    "SHIELD_AGENTS_DOMAIN=$AgentsDomain",
    "ACME_EMAIL=$AcmeEmail",
    "SHIELD_TLS_ISSUER=$TlsIssuer",
    "SHIELD_ADMIN_ALLOWED_CIDRS=$AdminAllowedCidrs",
    'SHIELD_API_UPSTREAM=127.0.0.1:8080',
    'SHIELD_AGENT_UPSTREAM=127.0.0.1:8081',
    "SHIELD_WEB_ROOT=$($webDest -replace '\\','/')",
    "SHIELD_AGENTS_CA_FILE=$((Join-Path $secretsDir 'agents_ca.pem') -replace '\\','/')",
    "XDG_DATA_HOME=$((Join-Path $caddyDir 'data') -replace '\\','/')",
    "XDG_CONFIG_HOME=$((Join-Path $caddyDir 'config') -replace '\\','/')"
)
Write-Utf8File (Join-Path $caddyDir 'caddy.env') (($caddyEnv -join "`n") + "`n")
Invoke-Native $caddyBin @('validate', '--config', (Join-Path $caddyDir 'Caddyfile'), '--adapter', 'caddyfile', '--envfile', (Join-Path $caddyDir 'caddy.env')) | Out-Null

if (-not $caddySvc) {
    $bin = "`"$caddyBin`" run --config `"$(Join-Path $caddyDir 'Caddyfile')`" --adapter caddyfile --envfile `"$(Join-Path $caddyDir 'caddy.env')`""
    New-Service -Name 'ShieldCaddy' -DisplayName 'Ransomware Shield - Caddy' -BinaryPathName $bin -StartupType Automatic -DependsOn 'ShieldControlPlane' | Out-Null
    & sc.exe failure ShieldCaddy reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
    Write-Host "  servicio ShieldCaddy registrado"
}
Start-Service ShieldCaddy

# ── 7. Firewall ──────────────────────────────────────────────────────
if (-not $SkipFirewall) {
    Write-Step "Firewall de Windows: entrada TCP $($listenPorts -join ', ')"
    Get-NetFirewallRule -Name 'RansomwareShield-HTTPS' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -Name 'RansomwareShield-HTTPS' -DisplayName "Ransomware Shield (Caddy $($listenPorts -join '/'))" -Direction Inbound -Protocol TCP -LocalPort $listenPorts -Action Allow -Program $caddyBin | Out-Null
} else {
    Write-Warning "Firewall sin tocar (-SkipFirewall): otros equipos no van a llegar a TCP $($listenPorts -join ', ') hasta que lo abras."
}

# ── 8. Backup diario ─────────────────────────────────────────────────
Write-Step "Tarea programada de backup diario ($BackupTime, retención $BackupRetentionDays días)"
$backupScript = Join-Path $InstallDir 'Backup-ControlPlane.ps1'
Copy-Item (Join-Path $PSScriptRoot 'Backup-ControlPlane.ps1') $backupScript -Force
Copy-Item (Join-Path $PSScriptRoot 'ShieldDeploy.psm1') (Join-Path $InstallDir 'ShieldDeploy.psm1') -Force
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$backupScript`" -DataDir `"$DataDir`" -PgBin `"$PgBin`" -PgPort $PgPort -RetentionDays $BackupRetentionDays"
$trigger = New-ScheduledTaskTrigger -Daily -At $BackupTime
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
Register-ScheduledTask -TaskName 'RansomwareShield-Backup' -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null

# ── 9. Resumen ───────────────────────────────────────────────────────
Write-Step "Listo"
Get-Service ShieldPostgres, ShieldControlPlane, ShieldCaddy | Format-Table Name, Status, StartType -AutoSize
Write-Host "Consola:        https://$AppDomain"
Write-Host "Canal agentes:  https://$AgentsDomain (mTLS)"
Write-Host "Datos:          $DataDir"
Write-Host "Configuración:  $envFile"
if ($TlsIssuer -eq 'internal') {
    Write-Warning "TLS interno: los agentes necesitan --server-ca-file con la raíz de Caddy: $((Join-Path $caddyDir 'data\caddy\pki\authorities\local\root.crt'))"
}
