#!/usr/bin/env pwsh
# ============================================================================
# SMB FILE AUDIT MONITOR — install-all.ps1
#
# THE single command. Run it with no arguments and it ASKS you everything it
# needs (prompts with sensible defaults), shows you the full configuration,
# and waits for you to type "yes" before touching anything. Or point it at a
# manifest you already have (-ManifestPath) and it still shows the summary
# and asks for confirmation before proceeding.
#
# SELF-HEALING — scoped to infrastructure plumbing, not security posture:
#   - sqlcmd missing on this workstation -> attempts a silent winget install
#   - IIS role + the Hosting Bundle missing on the web host -> installed
#   - A findable/enrollable HTTPS certificate -> install-webapp.ps1 looks for
#     an existing one, then tries domain CA enrollment
#   - SPN for the app pool account -> best-effort setspn after WebApp install
#     (narrow: it only registers an SPN for an account you already named and
#     already granted local Admin to run this as — not a new grant of access)
#
# Deliberately NOT self-healed, by design — these are either privileged
# administration or a security-relevant trust decision, and doing them
# silently inside an installer is worse than a failed deployment:
#   - WinRM unreachable on a target: this script will NOT remotely invoke
#     Enable-PSRemoting over WMI using your admin credentials. Enable it by
#     hand (Enable-PSRemoting -Force) or via GPO, then re-run.
#   - SQL login/role_webapp for the app pool account: this script checks for
#     it and tells you if it's missing; it does NOT create logins or grant
#     database roles on its own. Grant it yourself, then re-run.
#   - A missing certificate is never papered over with a self-signed one —
#     see install-webapp.ps1. TrustServerCertificate=false in
#     appsettings.Production.json reflects the same stance.
#
# Usage:
#   .\install-all.ps1                                   # fully interactive
#   .\install-all.ps1 -ManifestPath .\deployment.manifest.psd1   # load, confirm, run
#   .\install-all.ps1 -ManifestPath .\deployment.manifest.psd1 -NotifyApiKey $k -JwtSigningKey $j
#   .\install-all.ps1 -ManifestPath .\deployment.manifest.psd1 -Uninstall
#
# PREREQUISITES this script cannot self-heal:
#   - You need local Administrator on the WebApp host and every file server,
#     and sysadmin on SQL (unless -SkipDatabase), on the account you log in with.
#   - install-service.ps1 and install-webapp.ps1 must sit next to this script.
#   - dotnet publish output for WatcherService and WebApp must already exist
#     at the paths you give it.
# ============================================================================

param(
    [Parameter(Mandatory=$false)] [string]$ManifestPath,
    [Parameter(Mandatory=$false)] [string]$NotifyApiKey,
    [Parameter(Mandatory=$false)] [string]$JwtSigningKey,
    [Parameter(Mandatory=$false)] [System.Management.Automation.PSCredential]$Credential,
    [Parameter(Mandatory=$false)] [System.Security.SecureString]$AppPoolIdentityPassword,
    [Parameter(Mandatory=$false)] [System.Security.SecureString]$SqlLoginPassword,
    [Parameter(Mandatory=$false)] [switch]$SkipDatabase,
    [Parameter(Mandatory=$false)] [switch]$NoSelfHeal,
    [Parameter(Mandatory=$false)] [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

function Write-Step    { param([string]$m) Write-Host ""; Write-Host "=== $m ===" -ForegroundColor Cyan }
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $color = switch ($Level) { "ERROR" {"Red"} "WARN" {"Yellow"} default {"Gray"} }
    Write-Host "[$ts] [$Level] $Message" -ForegroundColor $color
}

function New-RandomSecret {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    return [Convert]::ToBase64String($bytes)
}

function ConvertFrom-SecureStringPlain {
    param([System.Security.SecureString]$Secure)
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [System.Runtime.InteropServices.Marshal]::PtrToStringUni($bstr) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Invoke-WithRetry {
    param([scriptblock]$Action, [int]$MaxAttempts = 3, [int]$DelaySeconds = 5, [string]$Description = "operation")
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        try { return & $Action }
        catch {
            if ($attempt -eq $MaxAttempts) { throw }
            Write-Log "$Description failed (attempt $attempt/$MaxAttempts): $_ — retrying in ${DelaySeconds}s" "WARN"
            Start-Sleep -Seconds $DelaySeconds
        }
    }
}

function Read-WithDefault {
    param([string]$Prompt, [string]$Default = "")
    $suffix = if ($Default) { " [$Default]" } else { "" }
    $val = Read-Host "$Prompt$suffix"
    if ([string]::IsNullOrWhiteSpace($val)) { return $Default }
    return $val
}

function Read-YesNo {
    param([string]$Prompt, [bool]$DefaultYes = $false)
    $suffix = if ($DefaultYes) { " [Y/n]" } else { " [y/N]" }
    $val = Read-Host "$Prompt$suffix"
    if ([string]::IsNullOrWhiteSpace($val)) { return $DefaultYes }
    return $val -match '^(y|yes)$'
}

# ----------------------------------------------------------------------------
# Interactive manifest gathering (used when no -ManifestPath, or it's missing)
# ----------------------------------------------------------------------------
function Read-ManifestInteractively {
    Write-Step "Interactive setup — answer these once; you'll get a chance to review everything before anything runs"

    $env = Read-WithDefault "Environment (Development/Production)" "Production"
    $domain = Read-WithDefault "Domain name" "ap-architekten.local"

    Write-Host ""
    Write-Host "--- SQL Server ---"
    $sqlHost = Read-WithDefault "SQL host (FQDN)" "sql01.$domain"
    $authMode = if ($env -eq "Development") { "SqlLogin" } else { "Integrated" }
    $authMode = Read-WithDefault "Auth mode (Integrated/SqlLogin) — Integrated for native Windows SQL, SqlLogin for Dockerized dev SQL" $authMode
    $sqlLoginUser = ""
    if ($authMode -eq "SqlLogin") { $sqlLoginUser = Read-WithDefault "SQL login username" "sfam_webapp" }
    $initScript = Read-WithDefault "Path to init-database.sql" (Join-Path $ScriptRoot "..\database\init-database.sql")

    Write-Host ""
    Write-Host "--- WebApp (IIS host) ---"
    $webHost = Read-WithDefault "WebApp host (FQDN)" "auditapp.$domain"
    $siteName = Read-WithDefault "IIS site name" "SmbFileAuditMonitor"
    $appPoolName = Read-WithDefault "IIS app pool name" "$siteName-Pool"
    $webPublish = Read-WithDefault "Path to WebApp publish output (dotnet publish)" "C:\Deploy\webapp-publish"
    $webInstall = Read-WithDefault "WebApp install path on the IIS host" "C:\inetpub\$siteName"
    $httpsPort = [int](Read-WithDefault "HTTPS port" "443")
    $certThumb = Read-WithDefault "Certificate thumbprint (leave as AUTO to find-by-name or enroll from the domain CA; it will NOT self-sign)" "AUTO"
    $certTemplate = Read-WithDefault "AD CS certificate template name (used only if a cert must be enrolled)" "WebServer"
    $appPoolUser = Read-WithDefault "Domain account the app pool runs as (DOMAIN\user)" "$($domain.Split('.')[0].ToUpper())\svc-sfam-web"

    Write-Host ""
    Write-Host "--- File servers --- (enter at least one; in lab.local this is usually the same host as the WebApp)"
    $fileServers = @()
    $more = $true
    $n = 1
    while ($more) {
        Write-Host ""
        Write-Host "File server #$n"
        $fsHost = Read-WithDefault "  Computer name (FQDN)" $(if ($n -eq 1 -and $env -eq "Development") { $webHost } else { "" })
        if ([string]::IsNullOrWhiteSpace($fsHost)) { Write-Log "  (empty — stopping file-server entry)"; break }
        $fsDisplay = Read-WithDefault "  Display name" ($fsHost.Split('.')[0].ToUpper())
        $fsPublish = Read-WithDefault "  Watcher publish path" "C:\Deploy\watcher-publish"
        $fsInstall = Read-WithDefault "  Watcher install path" "C:\Program Files\SmbFileAuditMonitor\Watcher"
        $fsService = Read-WithDefault "  Service name" "SmbFileAuditMonitor"
        $fsShareAudit = Read-YesNo "  Enable File Share auditing (adds client IP) on this server?" $false
        $sharesRaw = Read-WithDefault "  Monitored share paths, comma-separated" "D:\Shares\Finance,D:\Shares\HR,D:\Shares\Legal"
        $shares = $sharesRaw.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }

        $fileServers += @{
            ComputerName            = $fsHost
            DisplayName             = $fsDisplay
            WatcherPublishPath      = $fsPublish
            WatcherInstallPath      = $fsInstall
            ServiceName             = $fsService
            EnableFileShareAuditing = $fsShareAudit
            MonitoredShares         = @($shares)
        }
        $n++
        $more = Read-YesNo "Add another file server?" $false
    }
    if ($fileServers.Count -eq 0) { throw "At least one file server is required." }

    $notifyUrl = Read-WithDefault "WatcherSettings:WebAppNotifyUrl (must match appsettings.$env.json)" "https://$webHost/api/notify"

    return @{
        Environment = $env
        DomainName  = $domain
        SqlHost = @{
            ComputerName        = $sqlHost
            InitScriptLocalPath = $initScript
            AuthMode            = $authMode
            SqlLoginUser        = $sqlLoginUser
        }
        WebApp = @{
            ComputerName           = $webHost
            SiteName               = $siteName
            AppPoolName            = $appPoolName
            PublishPath            = $webPublish
            InstallPath            = $webInstall
            HttpsPort              = $httpsPort
            CertificateThumbprint  = $certThumb
            CertificateTemplateName = $certTemplate
            AppPoolIdentityUser    = $appPoolUser
        }
        FileServers = $fileServers
        WebAppNotifyUrlTemplate = $notifyUrl
    }
}

# ----------------------------------------------------------------------------
# psd1 serializer — so a gathered/updated manifest can be saved for reuse
# ----------------------------------------------------------------------------
function ConvertTo-Psd1Value {
    param($Value, [int]$Indent = 1)
    $pad = "    " * $Indent
    $padClose = "    " * ($Indent - 1)
    if ($Value -is [bool]) { return $(if ($Value) { '$true' } else { '$false' }) }
    if ($Value -is [int] -or $Value -is [long]) { return "$Value" }
    if ($Value -is [array]) {
        if ($Value.Count -eq 0) { return "@()" }
        $items = $Value | ForEach-Object { "$pad$(ConvertTo-Psd1Value $_ ($Indent + 1))" }
        return "@(`n" + ($items -join ",`n") + "`n$padClose)"
    }
    if ($Value -is [hashtable] -or $Value -is [System.Collections.Specialized.OrderedDictionary]) {
        $lines = foreach ($k in $Value.Keys) { "$pad$k = $(ConvertTo-Psd1Value $Value[$k] ($Indent + 1))" }
        return "@{`n" + ($lines -join "`n") + "`n$padClose}"
    }
    $escaped = "$Value" -replace '"', '`"'
    return "`"$escaped`""
}

function Save-Manifest {
    param([hashtable]$Manifest, [string]$Path)
    $body = ConvertTo-Psd1Value $Manifest 1
    $header = "# Generated/updated by install-all.ps1 on $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'). Hand-editable.`n"
    Set-Content -Path $Path -Value ($header + $body) -Encoding UTF8
    Write-Log "Manifest saved: $Path"
}

# ----------------------------------------------------------------------------
# Load or gather the manifest
# ----------------------------------------------------------------------------
$manifestWasGathered = $false
if ($ManifestPath -and (Test-Path $ManifestPath)) {
    Write-Step "Loading manifest: $ManifestPath"
    $manifest = Import-PowerShellDataFile -Path $ManifestPath
} else {
    if ($ManifestPath) { Write-Log "Manifest not found at $ManifestPath — switching to interactive setup" "WARN" }
    $manifest = Read-ManifestInteractively
    $manifestWasGathered = $true
    if (-not $ManifestPath) { $ManifestPath = Join-Path $ScriptRoot "deployment.generated.psd1" }
}

# Normalize optional keys so the rest of the script can assume they exist
if (-not $manifest.WebApp.ContainsKey('AppPoolName') -or -not $manifest.WebApp.AppPoolName) {
    $manifest.WebApp.AppPoolName = "$($manifest.WebApp.SiteName)-Pool"
}
if (-not $manifest.WebApp.ContainsKey('CertificateTemplateName') -or -not $manifest.WebApp.CertificateTemplateName) {
    $manifest.WebApp.CertificateTemplateName = "WebServer"
}
if (-not $manifest.WebApp.ContainsKey('CertificateThumbprint') -or -not $manifest.WebApp.CertificateThumbprint) {
    $manifest.WebApp.CertificateThumbprint = "AUTO"
}
if (-not $manifest.WebApp.ContainsKey('HostingBundleDownloadUrl') -or -not $manifest.WebApp.HostingBundleDownloadUrl) {
    $manifest.WebApp.HostingBundleDownloadUrl = "https://aka.ms/dotnet/hosting-bundle"   # VERIFY this matches your .NET version
}
if (-not $manifest.WebApp.ContainsKey('HostingBundleLocalPath')) {
    $manifest.WebApp.HostingBundleLocalPath = $null   # set in the manifest to a pre-staged installer path to skip the download attempt entirely
}

$installServiceScript = Join-Path $ScriptRoot "install-service.ps1"
$installWebappScript  = Join-Path $ScriptRoot "install-webapp.ps1"
foreach ($p in @($installServiceScript, $installWebappScript)) {
    if (-not (Test-Path $p)) { throw "Required script not found next to install-all.ps1: $p" }
}

# ----------------------------------------------------------------------------
# Summary + confirmation — ALWAYS shown, even for a pre-existing manifest
# ----------------------------------------------------------------------------
Write-Step "Configuration review"
Write-Host "Environment         : $($manifest.Environment)"
Write-Host "Domain              : $($manifest.DomainName)"
Write-Host ""
Write-Host "SQL host            : $($manifest.SqlHost.ComputerName)   (auth: $($manifest.SqlHost.AuthMode))"
if ($manifest.SqlHost.AuthMode -eq "SqlLogin") { Write-Host "  SQL login         : $($manifest.SqlHost.SqlLoginUser)" }
Write-Host "  init script       : $($manifest.SqlHost.InitScriptLocalPath)"
Write-Host ""
Write-Host "WebApp host         : $($manifest.WebApp.ComputerName)"
Write-Host "  IIS site          : $($manifest.WebApp.SiteName)  (pool: $($manifest.WebApp.AppPoolName))"
Write-Host "  HTTPS port        : $($manifest.WebApp.HttpsPort)"
Write-Host "  Certificate       : $($manifest.WebApp.CertificateThumbprint)  (if AUTO: finds-by-name or enrolls from CA, template: $($manifest.WebApp.CertificateTemplateName); will NOT self-sign)"
Write-Host "  App pool identity : $($manifest.WebApp.AppPoolIdentityUser)"
Write-Host "  Publish -> Install: $($manifest.WebApp.PublishPath)  ->  $($manifest.WebApp.InstallPath)"
Write-Host ""
Write-Host "File servers ($($manifest.FileServers.Count)):"
foreach ($fs in $manifest.FileServers) {
    Write-Host "  - $($fs.DisplayName) [$($fs.ComputerName)]  service: $($fs.ServiceName)  FileShareAuditing: $($fs.EnableFileShareAuditing)"
    Write-Host "      shares: $($fs.MonitoredShares -join ', ')"
}
Write-Host ""
Write-Host "Notify URL template : $($manifest.WebAppNotifyUrlTemplate)"
Write-Host ""

if (-not (Read-YesNo "Proceed with EXACTLY this configuration?" $false)) {
    if ($manifestWasGathered) { Save-Manifest -Manifest $manifest -Path $ManifestPath; Write-Log "Saved what you entered to $ManifestPath — edit it by hand and re-run with -ManifestPath $ManifestPath." }
    Write-Log "Aborted — nothing was changed on any target." "WARN"
    exit 1
}
if ($manifestWasGathered) { Save-Manifest -Manifest $manifest -Path $ManifestPath }

$results = [ordered]@{}

# ----------------------------------------------------------------------------
# Credentials & secrets
# ----------------------------------------------------------------------------
Write-Step "Credentials"
if (-not $Credential) {
    $Credential = Get-Credential -Message "Account with local Administrator on the WebApp host and every file server (and sysadmin on SQL, unless -SkipDatabase)"
}
if (-not $AppPoolIdentityPassword) {
    $AppPoolIdentityPassword = Read-Host -AsSecureString -Prompt "Password for $($manifest.WebApp.AppPoolIdentityUser)"
}
if ($manifest.SqlHost.AuthMode -eq "SqlLogin" -and -not $SkipDatabase -and -not $Uninstall -and -not $SqlLoginPassword) {
    $SqlLoginPassword = Read-Host -AsSecureString -Prompt "Password for SQL login $($manifest.SqlHost.SqlLoginUser)"
}

$generatedSecrets = $false
if (-not $NotifyApiKey)  { $NotifyApiKey  = New-RandomSecret; $generatedSecrets = $true }
if (-not $JwtSigningKey) { $JwtSigningKey = New-RandomSecret; $generatedSecrets = $true }

# ----------------------------------------------------------------------------
# Preflight + SELF-HEAL: WinRM reachability
# ----------------------------------------------------------------------------
Write-Step "Preflight: WinRM reachability"
$allTargets = @($manifest.WebApp.ComputerName) + ($manifest.FileServers | ForEach-Object { $_.ComputerName }) | Select-Object -Unique
$unreachable = @()
foreach ($t in $allTargets) {
    $ok = $false
    try { Test-WSMan -ComputerName $t -ErrorAction Stop | Out-Null; $ok = $true }
    catch { Write-Log "  $t — NOT reachable via WinRM" "ERROR" }
    if ($ok) { Write-Log "  $t — reachable" } else { $unreachable += $t }
}
if ($unreachable.Count -gt 0) {
    # Deliberately not self-healed: remotely invoking Enable-PSRemoting over
    # WMI with your admin credentials against a box that isn't currently
    # accepting remote management is a bigger attack-surface increase than
    # the few minutes it takes to enable it by hand once per box.
    throw "WinRM unreachable on: $($unreachable -join ', '). Run 'Enable-PSRemoting -Force' on each (or push it via GPO), then re-run."
}

# ----------------------------------------------------------------------------
# Uninstall path
# ----------------------------------------------------------------------------
if ($Uninstall) {
    Write-Step "UNINSTALL mode — removing the IIS site/pool and every Watcher service"
    $webSession = New-PSSession -ComputerName $manifest.WebApp.ComputerName -Credential $Credential
    Invoke-Command -Session $webSession -FilePath $installWebappScript -ArgumentList @(
        $manifest.WebApp.SiteName, $manifest.WebApp.PublishPath, $manifest.WebApp.InstallPath,
        $manifest.Environment, $manifest.WebApp.HttpsPort, "AUTO", $manifest.WebApp.ComputerName,
        $manifest.WebApp.CertificateTemplateName, $null, $null,
        $manifest.WebApp.AppPoolIdentityUser, $AppPoolIdentityPassword, "unused", "unused",
        $manifest.WebApp.AppPoolName, $true
    )
    Remove-PSSession $webSession
    foreach ($fs in $manifest.FileServers) {
        $s = New-PSSession -ComputerName $fs.ComputerName -Credential $Credential
        Invoke-Command -Session $s -FilePath $installServiceScript -ArgumentList @(
            $fs.ServiceName, $fs.WatcherPublishPath, $fs.WatcherInstallPath, $fs.DisplayName,
            "unused", "unused", $manifest.Environment, "NT AUTHORITY\SYSTEM", $true
        )
        Remove-PSSession $s
    }
    Write-Log "Uninstall completed on all targets."
    exit 0
}

# ----------------------------------------------------------------------------
# Step 1: Database schema + SELF-HEAL: app pool account's SQL login/role
# ----------------------------------------------------------------------------
if (-not $SkipDatabase) {
    Write-Step "Step 1/4: Database schema on $($manifest.SqlHost.ComputerName) ($($manifest.SqlHost.AuthMode))"
    try {
        if (-not (Get-Command sqlcmd -ErrorAction SilentlyContinue)) {
            if ($NoSelfHeal) { throw "sqlcmd not found and -NoSelfHeal set. winget install Microsoft.SqlServer.CmdLineUtils" }
            Write-Log "sqlcmd not found — attempting silent winget install (self-heal)" "WARN"
            & winget install --id Microsoft.SqlServer.CmdLineUtils -e --silent --accept-package-agreements --accept-source-agreements
            if (-not (Get-Command sqlcmd -ErrorAction SilentlyContinue)) { throw "sqlcmd still not found after winget install attempt" }
        }
        $initScript = $manifest.SqlHost.InitScriptLocalPath
        # Relative paths resolve against the manifest's folder, not whatever the shell's cwd happens to be.
        if (-not [System.IO.Path]::IsPathRooted($initScript)) {
            $initScript = Join-Path (Split-Path -Parent (Resolve-Path $ManifestPath)) $initScript
        }
        if (-not (Test-Path $initScript)) { throw "Init script not found: $initScript" }

        if ($manifest.SqlHost.AuthMode -eq "SqlLogin") {
            $plainPwd = ConvertFrom-SecureStringPlain $SqlLoginPassword
            Write-Log "Running $initScript against $($manifest.SqlHost.ComputerName) (SQL login: $($manifest.SqlHost.SqlLoginUser))"
            Invoke-WithRetry -Description "sqlcmd (schema)" -Action {
                & sqlcmd -S $manifest.SqlHost.ComputerName -U $manifest.SqlHost.SqlLoginUser -P $plainPwd -i $initScript -b
                if ($LASTEXITCODE -ne 0) { throw "sqlcmd exited with code $LASTEXITCODE" }
            }
            $plainPwd = $null
        } else {
            Write-Log "Running $initScript against $($manifest.SqlHost.ComputerName) (Integrated Security)"
            Invoke-WithRetry -Description "sqlcmd (schema)" -Action {
                & sqlcmd -S $manifest.SqlHost.ComputerName -E -i $initScript -b
                if ($LASTEXITCODE -ne 0) { throw "sqlcmd exited with code $LASTEXITCODE" }
            }

            # Deliberately NOT self-healed: creating SQL logins and granting
            # database roles is privileged administration. This script checks
            # and tells you what's missing; it does not grant access on its
            # own, even though it has sysadmin creds in hand to do it with.
            $appPoolUserEscaped = $manifest.WebApp.AppPoolIdentityUser -replace "'", "''"
            $checkSql = @"
SELECT CASE WHEN EXISTS (
    SELECT 1 FROM FileAuditDb.sys.database_role_members rm
    JOIN FileAuditDb.sys.database_principals r ON rm.role_principal_id = r.principal_id
    JOIN FileAuditDb.sys.database_principals m ON rm.member_principal_id = m.principal_id
    WHERE r.name = 'role_webapp' AND m.name = N'$appPoolUserEscaped'
) THEN 1 ELSE 0 END AS HasRole;
"@
            try {
                $out = $checkSql | & sqlcmd -S $manifest.SqlHost.ComputerName -E -b -h -1
                if ($LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }
                if (($out -join '') -match '1') {
                    Write-Log "SQL role_webapp already granted to $($manifest.WebApp.AppPoolIdentityUser)"
                } else {
                    Write-Log "$($manifest.WebApp.AppPoolIdentityUser) does NOT have role_webapp yet. Grant it yourself before the site will work:" "WARN"
                    Write-Log "  CREATE LOGIN [$($manifest.WebApp.AppPoolIdentityUser)] FROM WINDOWS;" "WARN"
                    Write-Log "  USE FileAuditDb; CREATE USER [$($manifest.WebApp.AppPoolIdentityUser)] FOR LOGIN [$($manifest.WebApp.AppPoolIdentityUser)];" "WARN"
                    Write-Log "  ALTER ROLE role_webapp ADD MEMBER [$($manifest.WebApp.AppPoolIdentityUser)];" "WARN"
                }
            } catch {
                Write-Log "Could not check SQL role_webapp membership for $($manifest.WebApp.AppPoolIdentityUser): $_ — verify it by hand." "WARN"
            }
        }
        $results["Database"] = "OK"
        Write-Log "Database schema applied."
    } catch {
        $results["Database"] = "FAILED: $_"
        Write-Log "Database step failed: $_" "ERROR"
    }
} else {
    $results["Database"] = "SKIPPED (-SkipDatabase)"
}

# ----------------------------------------------------------------------------
# Step 2: File servers — audit policy, SACLs, Watcher Service
# ----------------------------------------------------------------------------
Write-Step "Step 2/4: File servers — audit policy, SACLs, Watcher Service"
foreach ($fs in $manifest.FileServers) {
    $target = $fs.ComputerName
    $session = $null
    Write-Log "--- $target ($($fs.DisplayName)) ---"
    try {
        $session = Invoke-WithRetry -Description "PSSession to $target" -Action { New-PSSession -ComputerName $target -Credential $Credential }

        Invoke-Command -Session $session -ArgumentList $fs.MonitoredShares, $fs.EnableFileShareAuditing -ScriptBlock {
            param($shares, $enableFileShareAuditing)
            auditpol /set /subcategory:"File System" /success:enable | Out-Null
            # 4656/4658 (Handle-Anforderung/-Schliessung) fuer die Korrelation (Spec 3b)
            auditpol /set /subcategory:"Handle Manipulation" /success:enable | Out-Null
            if ($enableFileShareAuditing) { auditpol /set /subcategory:"File Share" /success:enable | Out-Null }
            wevtutil sl Security /ms:1073741824 /rt:true
            # SACL per Set-Acl: icacls kann keine SACLs setzen ("/grant ...(S)" waere ein DACL-Eintrag "Synchronize").
            $rights = [Security.AccessControl.FileSystemRights]"CreateFiles,AppendData,WriteData,WriteAttributes,WriteExtendedAttributes,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership"
            $everyone = New-Object Security.Principal.SecurityIdentifier "S-1-1-0"
            foreach ($share in $shares) {
                if (-not (Test-Path $share)) { "WARNING: $share does not exist on this host — skipped"; continue }
                $acl = Get-Acl $share -Audit
                $rule = New-Object Security.AccessControl.FileSystemAuditRule($everyone, $rights, "ContainerInherit,ObjectInherit", "None", "Success")
                $acl.AddAuditRule($rule)
                Set-Acl $share $acl
                $ok = @((Get-Acl $share -Audit).Audit | Where-Object {
                    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) -eq $everyone -and
                    ($_.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit) -and
                    ($_.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ContainerInherit) }).Count -gt 0
                if (-not $ok) { "ERROR: SACL on $share could not be verified" }
            }
            "SACL/audit-policy configured for $($shares.Count) share(s)"
        } | ForEach-Object { Write-Log "  $_" }

        $remotePublish = "C:\Deploy\watcher-publish"
        Invoke-Command -Session $session -ArgumentList $remotePublish -ScriptBlock {
            param($p)
            if (Test-Path $p) { Remove-Item $p -Recurse -Force }
            New-Item -ItemType Directory -Path $p -Force | Out-Null
        }
        Write-Log "  Copying watcher binaries to $target`:$remotePublish ..."
        Copy-Item -Path (Join-Path $fs.WatcherPublishPath '*') -Destination $remotePublish -ToSession $session -Recurse -Force

        Invoke-Command -Session $session -FilePath $installServiceScript -ArgumentList @(
            $fs.ServiceName, $remotePublish, $fs.WatcherInstallPath, $fs.DisplayName,
            $manifest.WebAppNotifyUrlTemplate, $NotifyApiKey, $manifest.Environment
        )

        Remove-PSSession $session
        $results[$target] = "OK"
    } catch {
        $results[$target] = "FAILED: $_"
        Write-Log "  $target failed: $_" "ERROR"
        if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue }
    }
}

# ----------------------------------------------------------------------------
# Step 3: WebApp (IIS) — self-heals IIS/Hosting Bundle/cert inside install-webapp.ps1
# ----------------------------------------------------------------------------
Write-Step "Step 3/4: WebApp (IIS) on $($manifest.WebApp.ComputerName)"
$session = $null
try {
    $session = Invoke-WithRetry -Description "PSSession to $($manifest.WebApp.ComputerName)" -Action {
        New-PSSession -ComputerName $manifest.WebApp.ComputerName -Credential $Credential
    }

    $remotePublish = "C:\Deploy\webapp-publish"
    Invoke-Command -Session $session -ArgumentList $remotePublish -ScriptBlock {
        param($p)
        if (Test-Path $p) { Remove-Item $p -Recurse -Force }
        New-Item -ItemType Directory -Path $p -Force | Out-Null
    }
    Write-Log "Copying webapp binaries to $($manifest.WebApp.ComputerName)`:$remotePublish ..."
    Copy-Item -Path (Join-Path $manifest.WebApp.PublishPath '*') -Destination $remotePublish -ToSession $session -Recurse -Force

    $webResult = Invoke-Command -Session $session -FilePath $installWebappScript -ArgumentList @(
        $manifest.WebApp.SiteName, $remotePublish, $manifest.WebApp.InstallPath,
        $manifest.Environment, $manifest.WebApp.HttpsPort, $manifest.WebApp.CertificateThumbprint,
        $manifest.WebApp.ComputerName, $manifest.WebApp.CertificateTemplateName,
        $manifest.WebApp.HostingBundleLocalPath, $manifest.WebApp.HostingBundleDownloadUrl,
        $manifest.WebApp.AppPoolIdentityUser, $AppPoolIdentityPassword, $NotifyApiKey, $JwtSigningKey,
        $manifest.WebApp.AppPoolName
    )

    if ($webResult -and $webResult.ResolvedCertificateThumbprint -and
        $webResult.ResolvedCertificateThumbprint -ne $manifest.WebApp.CertificateThumbprint) {
        Write-Log "Certificate was self-healed to thumbprint $($webResult.ResolvedCertificateThumbprint) — recording it in the manifest for next run"
        $manifest.WebApp.CertificateThumbprint = $webResult.ResolvedCertificateThumbprint
        Save-Manifest -Manifest $manifest -Path $ManifestPath
    }

    Remove-PSSession $session
    $results["WebApp"] = "OK"

    if (-not $NoSelfHeal) {
        Write-Log "Self-heal (best-effort): registering SPN for $($manifest.WebApp.AppPoolIdentityUser)"
        try {
            & setspn -S "HTTP/$($manifest.WebApp.ComputerName)" $manifest.WebApp.AppPoolIdentityUser 2>&1 | ForEach-Object { Write-Log "  $_" }
        } catch {
            Write-Log "SPN registration failed (likely insufficient rights) — Negotiate SSO may fall back to NTLM: $_" "WARN"
        }
    }
} catch {
    $results["WebApp"] = "FAILED: $_"
    Write-Log "WebApp step failed: $_" "ERROR"
    if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue }
}

# ----------------------------------------------------------------------------
# Step 4: End-to-end verification
# ----------------------------------------------------------------------------
Write-Step "Step 4/4: End-to-end verification"
try {
    $webSession = New-PSSession -ComputerName $manifest.WebApp.ComputerName -Credential $Credential
    $webStatus = Invoke-Command -Session $webSession -ArgumentList $manifest.WebApp.SiteName, $manifest.WebApp.AppPoolName -ScriptBlock {
        param($site, $pool)
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            SiteState = (Get-Website -Name $site -ErrorAction SilentlyContinue).State
            PoolState = (Get-WebAppPoolState -Name $pool -ErrorAction SilentlyContinue).Value
        }
    }
    Write-Log "WebApp — site: $($webStatus.SiteState)   app pool: $($webStatus.PoolState)"
    Remove-PSSession $webSession

    foreach ($fs in $manifest.FileServers) {
        $s = New-PSSession -ComputerName $fs.ComputerName -Credential $Credential
        $status = Invoke-Command -Session $s -ScriptBlock { param($name) (Get-Service -Name $name -ErrorAction SilentlyContinue).Status } -ArgumentList $fs.ServiceName
        Write-Log "$($fs.DisplayName) watcher service status: $status"
        Remove-PSSession $s
    }
} catch {
    Write-Log "Verification pass had an error: $_" "WARN"
}

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------
Write-Step "SUMMARY"
$failed = $false
foreach ($key in $results.Keys) {
    $val = $results[$key]
    $level = if ($val -like "FAILED*") { $failed = $true; "ERROR" } else { "INFO" }
    Write-Log ("{0,-45} {1}" -f $key, $val) $level
}

if ($generatedSecrets) {
    Write-Host ""
    Write-Host "=== SAVE THESE NOW — shown once, not stored anywhere by this script ===" -ForegroundColor Yellow
    Write-Host "NotifyApiKey  : $NotifyApiKey"
    Write-Host "JwtSigningKey : $JwtSigningKey"
    Write-Host "Re-run with -NotifyApiKey / -JwtSigningKey using these values for any"
    Write-Host "future re-deploy, uninstall, or added file server."
}

if ($failed) { Write-Log "One or more steps failed — see above." "ERROR"; exit 1 }
else { Write-Log "All steps completed successfully."; exit 0 }
