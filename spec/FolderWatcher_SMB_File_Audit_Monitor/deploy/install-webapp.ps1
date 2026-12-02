#!/usr/bin/env pwsh
# ============================================================================
# SMB FILE AUDIT MONITOR — install-webapp.ps1
# Deploys the WebApp to IIS (ASP.NET Core Module, in-process) — spec calls
# for "Web App deployment to IIS (Windows Auth + JWT dual scheme)".
#
# SELF-HEALING: this script tries to fix its own prerequisites rather than
# just failing on them —
#   - IIS missing            -> installs the Web-Server role + management tools
#   - Hosting Bundle missing -> installs it from a local cache path if given,
#                               else attempts a download (see $HostingBundleDownloadUrl —
#                               VERIFY this URL is current for your .NET version;
#                               aka.ms redirectors move, this is not guaranteed)
#   - Certificate missing    -> tries an existing cert by DNS name, then domain CA
#                               enrollment (CertificateTemplateName). If BOTH fail,
#                               this script stops — it does NOT fall back to a
#                               self-signed certificate. A security-audit system
#                               silently downgrading its own TLS trust chain is a
#                               bigger problem than the deployment being blocked;
#                               appsettings.Production.json already requires
#                               TrustServerCertificate=false for the same reason.
#                               Issue/fix the cert by hand and re-run.
# None of this is bulletproof. A health-check failure at the end still means
# "look at this yourself", not "this definitely didn't work."
#
# Usage (as Administrator, on the IIS host):
#   .\install-webapp.ps1 -SiteName "SmbFileAuditMonitor" `
#                        -PublishPath "C:\Deploy\webapp-publish" `
#                        -InstallPath "C:\inetpub\SmbFileAuditMonitor" `
#                        -Environment Production `
#                        -HttpsPort 443 `
#                        -CertificateDnsName "auditapp.ap-architekten.local" `
#                        -AppPoolIdentityUser "AP-ARCHITEKTEN\svc-sfam-web" `
#                        -AppPoolIdentityPassword (Read-Host -AsSecureString) `
#                        -NotifyApiKey "***" -JwtSigningKey "***"
#
# -CertificateThumbprint is now OPTIONAL: pass it to pin a specific existing
# cert; omit it (or pass "AUTO") to let the script find/enroll/self-sign one
# by -CertificateDnsName instead. The thumbprint actually used is returned as
# this script's output object so a caller (install-all.ps1) can record it.
#
# STILL NOT done by this script — one-time AD/DB administration:
#   - AppPoolIdentityUser must exist as a domain account (or gMSA) with SQL
#     role_webapp granted on the SQL host (install-all.ps1 attempts this
#     itself for Integrated-auth environments; it is not part of this script).
#   - SPN registration (setspn) for clean Kerberos SSO — install-all.ps1
#     attempts this as a best-effort step after this script succeeds.
# ============================================================================

param(
    [Parameter(Mandatory=$true)]  [string]$SiteName,
    [Parameter(Mandatory=$true)]  [string]$PublishPath,
    [Parameter(Mandatory=$true)]  [string]$InstallPath,
    [Parameter(Mandatory=$true)]  [ValidateSet("Development","Production")] [string]$Environment,
    [Parameter(Mandatory=$false)] [int]$HttpsPort = 443,
    [Parameter(Mandatory=$false)] [string]$CertificateThumbprint = "AUTO",
    [Parameter(Mandatory=$true)]  [string]$CertificateDnsName,
    [Parameter(Mandatory=$false)] [string]$CertificateTemplateName = "WebServer",
    [Parameter(Mandatory=$false)] [string]$HostingBundleLocalPath,
    [Parameter(Mandatory=$false)] [string]$HostingBundleDownloadUrl = "https://aka.ms/dotnet/hosting-bundle",  # VERIFY before relying on this
    [Parameter(Mandatory=$true)]  [string]$AppPoolIdentityUser,
    [Parameter(Mandatory=$true)]  [System.Security.SecureString]$AppPoolIdentityPassword,
    [Parameter(Mandatory=$true)]  [string]$NotifyApiKey,
    [Parameter(Mandatory=$true)]  [string]$JwtSigningKey,
    [Parameter(Mandatory=$false)] [string]$AppPoolName,
    [Parameter(Mandatory=$false)] [switch]$Uninstall,
    [Parameter(Mandatory=$false)] [switch]$NoBackup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if (-not $AppPoolName) { $AppPoolName = "$SiteName-Pool" }

function Test-Administrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Write-Host "[$timestamp] [$Level] $Message"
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

function Deploy-Files {
    param([string]$From, [string]$To)
    if (-not (Test-Path $From)) { throw "Source path does not exist: $From" }
    if (Test-Path $To) {
        if (-not $NoBackup) {
            $backupPath = "$To.backup.$(Get-Date -Format 'yyyyMMdd-HHmmss')"
            Write-Log "Backing up existing install to $backupPath"
            Copy-Item -Path $To -Destination $backupPath -Recurse -Force
        }
    } else {
        New-Item -ItemType Directory -Path $To -Force | Out-Null
    }
    Write-Log "Deploying files: $From -> $To"
    Get-ChildItem -Path $From -Recurse | ForEach-Object {
        $targetPath = $_.FullName -replace [regex]::Escape($From), $To
        if ($_.PSIsContainer) {
            if (-not (Test-Path $targetPath)) { New-Item -ItemType Directory -Path $targetPath -Force | Out-Null }
        } else {
            Copy-Item -Path $_.FullName -Destination $targetPath -Force
        }
    }
}

function Write-DpapiSecret {
    param([string]$Name, [string]$Value, [string]$ReaderAccount)
    Add-Type -AssemblyName System.Security
    $secretDir = Join-Path $env:ProgramData "SmbFileAuditMonitor\secrets"
    if (-not (Test-Path $secretDir)) { New-Item -ItemType Directory -Path $secretDir -Force | Out-Null }
    $bytes     = [System.Text.Encoding]::UTF8.GetBytes($Value)
    $protected = [System.Security.Cryptography.ProtectedData]::Protect(
        $bytes, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
    $secretPath = Join-Path $secretDir "$Name.dat"
    [System.IO.File]::WriteAllBytes($secretPath, $protected)
    icacls $secretPath /inheritance:r /grant:r "SYSTEM:(R)" "Administrators:(R)" "$($ReaderAccount):(R)" | Out-Null
    Write-Log "Secret '$Name' protected via DPAPI (LocalMachine), readable by SYSTEM, Administrators, $ReaderAccount"
}

function Set-AspNetCoreEnvironment {
    param([string]$InstallPath, [string]$Environment)
    $webConfigPath = Join-Path $InstallPath "web.config"
    if (-not (Test-Path $webConfigPath)) { throw "web.config not found at $webConfigPath — was this published with 'dotnet publish' for IIS?" }
    [xml]$xml = Get-Content $webConfigPath
    $aspNetCore = $xml.configuration.'system.webServer'.aspNetCore
    if (-not $aspNetCore) { throw "web.config has no <aspNetCore> element — is AspNetCoreModuleV2 configured in the publish output?" }
    $envVars = $aspNetCore.SelectSingleNode("environmentVariables")
    if (-not $envVars) {
        $envVars = $xml.CreateElement("environmentVariables")
        $aspNetCore.AppendChild($envVars) | Out-Null
    } else {
        $envVars.RemoveAll()
    }
    $envVar = $xml.CreateElement("environmentVariable")
    $envVar.SetAttribute("name", "ASPNETCORE_ENVIRONMENT")
    $envVar.SetAttribute("value", $Environment)
    $envVars.AppendChild($envVar) | Out-Null
    $xml.Save($webConfigPath)
    Write-Log "web.config: ASPNETCORE_ENVIRONMENT=$Environment"
}

# ----------------------------------------------------------------------------
# SELF-HEAL: IIS role + management tools
# ----------------------------------------------------------------------------
function Ensure-IisInstalled {
    Import-Module ServerManager -ErrorAction SilentlyContinue
    $needed = @("Web-Server", "Web-Mgmt-Console", "Web-Scripting-Tools")
    $missing = $needed | Where-Object {
        $f = Get-WindowsFeature -Name $_ -ErrorAction SilentlyContinue
        -not $f -or $f.InstallState -ne "Installed"
    }
    if ($missing.Count -eq 0) { Write-Log "IIS role + management tools already installed"; return }
    Write-Log "Installing missing IIS features (self-heal): $($missing -join ', ')" "WARN"
    $result = Install-WindowsFeature -Name $missing -IncludeManagementTools
    if (-not $result.Success) { throw "Install-WindowsFeature did not report success for: $($missing -join ', ')" }
    if ($result.RestartNeeded -eq "Yes") {
        Write-Log "IIS install reports a restart is recommended — continuing anyway; re-run this script after a reboot if the site fails to start." "WARN"
    }
    Write-Log "IIS features installed."
}

# ----------------------------------------------------------------------------
# SELF-HEAL: ASP.NET Core Hosting Bundle (registers AspNetCoreModuleV2)
# ----------------------------------------------------------------------------
function Ensure-HostingBundle {
    param([string]$LocalCachePath, [string]$DownloadUrl)
    Import-Module WebAdministration -ErrorAction SilentlyContinue
    $ancm = Get-WebGlobalModule -Name "AspNetCoreModuleV2" -ErrorAction SilentlyContinue
    if ($ancm) { Write-Log "AspNetCoreModuleV2 already registered"; return }

    Write-Log "AspNetCoreModuleV2 missing — installing ASP.NET Core Hosting Bundle (self-heal)" "WARN"
    $installerPath = $null

    if ($LocalCachePath -and (Test-Path $LocalCachePath)) {
        $installerPath = $LocalCachePath
        Write-Log "Using pre-staged installer: $installerPath"
    } else {
        $tempPath = Join-Path $env:TEMP "dotnet-hosting-bundle.exe"
        try {
            Write-Log "No pre-staged installer given; attempting download from $DownloadUrl — VERIFY this URL matches the .NET version your binaries target."
            Invoke-WithRetry -Description "Hosting Bundle download" -Action {
                Invoke-WebRequest -Uri $DownloadUrl -OutFile $tempPath -UseBasicParsing
            }
            $installerPath = $tempPath
        } catch {
            throw "Could not obtain the ASP.NET Core Hosting Bundle (no -HostingBundleLocalPath given and download failed: $_). " +
                  "Download it manually (dotnet-hosting-<version>-win.exe matching your WebApp's target framework) and re-run with -HostingBundleLocalPath."
        }
    }

    $proc = Start-Process -FilePath $installerPath -ArgumentList "/install", "/quiet", "/norestart" -Wait -PassThru
    if ($proc.ExitCode -notin @(0, 3010)) { throw "Hosting Bundle installer exited with code $($proc.ExitCode)" }
    if ($proc.ExitCode -eq 3010) { Write-Log "Hosting Bundle install requires a restart to fully take effect." "WARN" }

    Write-Log "Recycling IIS (net stop/start was) to pick up the newly installed module..."
    net stop was /y | Out-Null
    net start w3svc | Out-Null

    $ancm = Get-WebGlobalModule -Name "AspNetCoreModuleV2" -ErrorAction SilentlyContinue
    if (-not $ancm) { throw "Hosting Bundle installer ran but AspNetCoreModuleV2 still isn't registered — a reboot is likely required." }
    Write-Log "AspNetCoreModuleV2 registered."
}

# ----------------------------------------------------------------------------
# SELF-HEAL: certificate — reuse pinned thumbprint, else find/enroll (never self-sign)
# ----------------------------------------------------------------------------
function Resolve-Certificate {
    param([string]$Thumbprint, [string]$DnsName, [string]$TemplateName)

    if ($Thumbprint -and $Thumbprint -ne "AUTO" -and $Thumbprint -notmatch '^0+$') {
        $pinned = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $Thumbprint }
        if ($pinned) { Write-Log "Using pinned certificate: $Thumbprint"; return $Thumbprint }
        Write-Log "Pinned thumbprint '$Thumbprint' not found in LocalMachine\My — self-healing" "WARN"
    }

    $existing = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq "CN=$DnsName" -or ($_.DnsNameList.Unicode -contains $DnsName) } |
        Where-Object { $_.NotAfter -gt (Get-Date) } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($existing) {
        Write-Log "Found existing valid certificate for '$DnsName': $($existing.Thumbprint) (expires $($existing.NotAfter))"
        return $existing.Thumbprint
    }

    Write-Log "No certificate for '$DnsName' — attempting enrollment from the domain CA (template: $TemplateName)" "WARN"
    try {
        $reqDir = Join-Path $env:TEMP "sfam-cert-$([guid]::NewGuid())"
        New-Item -ItemType Directory -Path $reqDir -Force | Out-Null
        $infPath = Join-Path $reqDir "request.inf"
        $csrPath = Join-Path $reqDir "request.csr"
        $cerPath = Join-Path $reqDir "response.cer"
        @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "CN=$DnsName"
KeySpec = 1
KeyLength = 2048
Exportable = TRUE
MachineKeySet = TRUE
SMIME = False
PrivateKeyArchive = FALSE
UserProtected = FALSE
UseExistingKeySet = FALSE
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
ProviderType = 12
RequestType = CMC
KeyUsage = 0xa0
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.1
[RequestAttributes]
CertificateTemplate = $TemplateName
"@ | Set-Content -Path $infPath -Encoding ASCII

        & certreq -new $infPath $csrPath 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "certreq -new failed (exit $LASTEXITCODE)" }
        & certreq -submit $csrPath $cerPath 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "certreq -submit failed (exit $LASTEXITCODE) — no reachable enterprise CA, or no '$TemplateName' template" }
        & certreq -accept $cerPath 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "certreq -accept failed (exit $LASTEXITCODE)" }

        $issued = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$DnsName" } |
            Sort-Object NotAfter -Descending | Select-Object -First 1
        if (-not $issued) { throw "certreq reported success but no matching certificate was found afterward" }
        Write-Log "Certificate enrolled from domain CA: $($issued.Thumbprint)"
        Remove-Item $reqDir -Recurse -Force -ErrorAction SilentlyContinue
        return $issued.Thumbprint
    } catch {
        # Deliberately NOT falling back to a self-signed certificate here.
        # This is a security-audit system; appsettings.Production.json already
        # requires TrustServerCertificate=false for SQL for the same reason —
        # silently downgrading the TLS trust chain to paper over a missing CA
        # cert is worse than stopping the deployment. Fix the real problem:
        # issue the cert by hand (or correct -CertificateTemplateName / CA
        # reachability) and re-run.
        throw "No usable certificate for '$DnsName': no existing cert found, and domain CA enrollment failed ($_). " +
              "This script will not self-sign. Issue a certificate for '$DnsName' (template '$TemplateName' or your own process) " +
              "and either place it in Cert:\LocalMachine\My or pass its thumbprint via -CertificateThumbprint, then re-run."
    }
}

try {
    Write-Log "SMB File Audit Monitor — WebApp (IIS) Installer"

    if (-not (Test-Administrator)) { throw "This script must be run as Administrator" }

    if ($Uninstall) {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        if (Get-Website -Name $SiteName -ErrorAction SilentlyContinue) { Remove-Website -Name $SiteName; Write-Log "Site removed: $SiteName" }
        if (Test-Path "IIS:\AppPools\$AppPoolName") { Remove-WebAppPool -Name $AppPoolName; Write-Log "App pool removed: $AppPoolName" }
        Write-Log "Uninstall completed"
        exit 0
    }

    Ensure-IisInstalled
    Ensure-HostingBundle -LocalCachePath $HostingBundleLocalPath -DownloadUrl $HostingBundleDownloadUrl
    Import-Module WebAdministration -ErrorAction Stop

    if (-not (Test-Path $PublishPath)) { throw "PublishPath does not exist: $PublishPath" }

    Deploy-Files -From $PublishPath -To $InstallPath
    Set-AspNetCoreEnvironment -InstallPath $InstallPath -Environment $Environment

    $resolvedThumbprint = Resolve-Certificate -Thumbprint $CertificateThumbprint -DnsName $CertificateDnsName -TemplateName $CertificateTemplateName

    $cred = New-Object System.Management.Automation.PSCredential($AppPoolIdentityUser, $AppPoolIdentityPassword)

    if (Test-Path "IIS:\AppPools\$AppPoolName") {
        Write-Log "App pool exists; reconfiguring: $AppPoolName"
    } else {
        New-WebAppPool -Name $AppPoolName | Out-Null
    }
    Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name managedRuntimeVersion -Value ""
    Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.identityType -Value 3
    Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.userName -Value $cred.UserName
    Set-ItemProperty "IIS:\AppPools\$AppPoolName" -Name processModel.password -Value $cred.GetNetworkCredential().Password
    Write-Log "App pool '$AppPoolName' identity set to $AppPoolIdentityUser"

    if (Get-Website -Name $SiteName -ErrorAction SilentlyContinue) {
        Write-Log "Site exists; reconfiguring: $SiteName"
        Set-ItemProperty "IIS:\Sites\$SiteName" -Name physicalPath -Value $InstallPath
        Set-ItemProperty "IIS:\Sites\$SiteName" -Name applicationPool -Value $AppPoolName
    } else {
        New-Website -Name $SiteName -PhysicalPath $InstallPath -ApplicationPool $AppPoolName -Port $HttpsPort -Ssl | Out-Null
    }

    Get-WebBinding -Name $SiteName -Protocol https | Remove-WebBinding -ErrorAction SilentlyContinue
    New-WebBinding -Name $SiteName -Protocol https -Port $HttpsPort -SslFlags 0 | Out-Null
    (Get-WebBinding -Name $SiteName -Protocol https).AddSslCertificate($resolvedThumbprint, "my")
    Write-Log "HTTPS binding on port $HttpsPort bound to certificate $resolvedThumbprint"

    Set-WebConfigurationProperty -Filter /system.webServer/security/authentication/windowsAuthentication `
        -Name enabled -Value $true -PSPath "IIS:\Sites\$SiteName"
    Write-Log "Windows Authentication enabled on site (Anonymous left enabled for the JWT path)"

    Write-DpapiSecret -Name "NotifyApiKey"  -Value $NotifyApiKey  -ReaderAccount $AppPoolIdentityUser
    Write-DpapiSecret -Name "JwtSigningKey" -Value $JwtSigningKey -ReaderAccount $AppPoolIdentityUser

    $ruleName = "SmbFileAuditMonitor-WebApp-$HttpsPort"
    if (-not (Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $HttpsPort -Action Allow | Out-Null
        Write-Log "Firewall rule created: $ruleName"
    }

    Restart-WebAppPool -Name $AppPoolName
    Start-Website -Name $SiteName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 3

    $poolState = (Get-WebAppPoolState -Name $AppPoolName).Value
    $siteState = (Get-Website -Name $SiteName).State
    Write-Log "App pool state: $poolState   Site state: $siteState"
    if ($poolState -ne "Started" -or $siteState -ne "Started") {
        Write-Log "App pool or site did not reach Started — check Event Viewer: Application, and $InstallPath\logs\stdout*.log" "WARN"
    }

    $healthOk = $false
    # Windows PowerShell 5.1 has no -SkipCertificateCheck (that's pwsh 7+ only),
    # and a freshly-enrolled cert's chain may not be trusted by this process's
    # default validation yet anyway — bypass
    # validation for this one local loopback check via ServicePointManager,
    # then restore it so nothing else in this process inherits the bypass.
    $originalCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        $resp = Invoke-WebRequest -Uri "https://localhost:$HttpsPort/health" -UseBasicParsing -TimeoutSec 10
        Write-Log "Health check: HTTP $($resp.StatusCode)"
        $healthOk = $true
    } catch {
        Write-Log "Health check failed (app may still be warming up, or /health is a different route): $_" "WARN"
    } finally {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $originalCallback
    }

    Write-Log ""
    Write-Log "NOT done by this script — one-time AD/DB administration:"
    Write-Log "  1. Confirm $AppPoolIdentityUser has SQL role_webapp (install-all.ps1 attempts this for Integrated-auth environments)"
    Write-Log "  2. SPN for Kerberos SSO (install-all.ps1 attempts setspn as a best-effort step)"
    Write-Log "WebApp (IIS) installation completed."

    [PSCustomObject]@{
        ResolvedCertificateThumbprint = $resolvedThumbprint
        SiteState                     = $siteState
        PoolState                     = $poolState
        HealthCheckOk                 = $healthOk
    }
} catch {
    Write-Log "FATAL ERROR: $_" "ERROR"
    exit 1
}
