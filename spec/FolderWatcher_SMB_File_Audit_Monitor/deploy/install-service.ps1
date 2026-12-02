#!/usr/bin/env pwsh
# ============================================================================
# SMB FILE AUDIT MONITOR — install-service.ps1
# PowerShell deployment script for Watcher Service
# 
# Usage (as Administrator on each file server):
#   # Development (lab.local):
#   .\install-service.ps1 -ServiceName "SmbFileAuditMonitor" `
#                        -PublishPath "C:\Deploy\watcher-publish" `
#                        -InstallPath "C:\Program Files\SmbFileAuditMonitor" `
#                        -DisplayName "LABFS01" `
#                        -WebAppUrl "https://auditapp.lab.local/api/notify" `
#                        -WebAppApiKey "***" `
#                        -Environment Development
#
#   # Production (ap-architekten.local) — IDENTICAL command, different -Environment:
#   .\install-service.ps1 -ServiceName "SmbFileAuditMonitor" `
#                        -PublishPath "C:\Deploy\watcher-publish" `
#                        -InstallPath "C:\Program Files\SmbFileAuditMonitor" `
#                        -DisplayName "FS01" `
#                        -WebAppUrl "https://auditapp.ap-architekten.local/api/notify" `
#                        -WebAppApiKey "***" `
#                        -Environment Production
#
# The SAME published binaries are used for both. Only -Environment differs.
# The API key is stored via Windows DPAPI, never written to a config file.
#
# ============================================================================

param(
    [Parameter(Mandatory=$true, HelpMessage="Name of the Windows Service")]
    [string]$ServiceName = "SmbFileAuditMonitor",
    
    [Parameter(Mandatory=$true, HelpMessage="Path to published watcher binaries")]
    [string]$PublishPath,
    
    [Parameter(Mandatory=$true, HelpMessage="Installation directory on target server")]
    [string]$InstallPath = "C:\Program Files\SmbFileAuditMonitor",
    
    [Parameter(Mandatory=$false, HelpMessage="Display name for this file server")]
    [string]$DisplayName = $env:COMPUTERNAME,
    
    [Parameter(Mandatory=$true, HelpMessage="Central web app notify URL")]
    [string]$WebAppUrl,
    
    [Parameter(Mandatory=$true, HelpMessage="API key for notify endpoint (stored via DPAPI, never written to config)")]
    [string]$WebAppApiKey,

    [Parameter(Mandatory=$true, HelpMessage="Target environment: Development (lab.local) or Production (ap-architekten.local)")]
    [ValidateSet("Development","Production")]
    [string]$Environment,
    
    [Parameter(Mandatory=$false, HelpMessage="Service account (defaults to Local System)")]
    [string]$ServiceAccount = "NT AUTHORITY\SYSTEM",
    
    [Parameter(Mandatory=$false, HelpMessage="Uninstall the service instead of installing")]
    [switch]$Uninstall,
    
    [Parameter(Mandatory=$false, HelpMessage="Skip backup of existing appsettings.json")]
    [switch]$NoBackup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ============================================================================
# Functions
# ============================================================================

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

function Test-ServiceExists {
    param([string]$Name)
    return (Get-Service -Name $Name -ErrorAction SilentlyContinue) -ne $null
}

function Stop-Service-Safe {
    param([string]$Name, [int]$TimeoutSeconds = 30)
    Write-Log "Stopping service: $Name"
    
    if (Test-ServiceExists $Name) {
        try {
            Stop-Service -Name $Name -Force -NoWait
            $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            
            while ((Test-ServiceExists $Name) -and (Get-Service -Name $Name).Status -ne "Stopped") {
                if ($stopwatch.ElapsedMilliseconds -gt ($TimeoutSeconds * 1000)) {
                    Write-Log "Service did not stop within $TimeoutSeconds seconds" "WARN"
                    break
                }
                Start-Sleep -Milliseconds 500
            }
            
            Write-Log "Service stopped successfully"
        } catch {
            Write-Log "Error stopping service: $_" "ERROR"
            throw
        }
    } else {
        Write-Log "Service does not exist; skipping stop"
    }
}

function Uninstall-Service {
    param([string]$Name)
    Write-Log "Uninstalling service: $Name"
    
    Stop-Service-Safe $Name
    
    if (Test-ServiceExists $Name) {
        sc.exe delete $Name | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Log "Service deleted successfully"
        } else {
            Write-Log "Failed to delete service (exit code: $LASTEXITCODE)" "ERROR"
            throw "Service deletion failed"
        }
    } else {
        Write-Log "Service already deleted or does not exist"
    }
}

function Install-Service {
    param(
        [string]$Name,
        [string]$DisplayName,
        [string]$BinaryPath,
        [string]$Account
    )
    
    Write-Log "Installing service: $Name"
    
    if (Test-ServiceExists $Name) {
        Write-Log "Service already exists; uninstalling first"
        Uninstall-Service $Name
    }
    
    # Create the service using sc.exe (more reliable than New-Service for managed services)
    $escapedBinaryPath = "`"$BinaryPath`""
    sc.exe create $Name `
        binPath= $escapedBinaryPath `
        DisplayName= $DisplayName `
        start= auto | Out-Null
    
    if ($LASTEXITCODE -ne 0) {
        Write-Log "Failed to create service (exit code: $LASTEXITCODE)" "ERROR"
        throw "Service creation failed"
    }
    
    # Set service account
    if ($Account -ne "NT AUTHORITY\SYSTEM") {
        sc.exe config $Name obj= $Account | Out-Null
    }
    
    # Set failure action: restart after 5 seconds
    sc.exe failure $Name reset= 300 actions= restart/5000 | Out-Null
    
    Write-Log "Service installed successfully"
    Write-Log "Service: $Name"
    Write-Log "Display Name: $DisplayName"
    Write-Log "Binary Path: $BinaryPath"
    Write-Log "Account: $Account"
}

function Deploy-Files {
    param([string]$From, [string]$To)
    
    Write-Log "Deploying files from $From to $To"
    
    if (-not (Test-Path $From)) {
        throw "Source path does not exist: $From"
    }
    
    if (Test-Path $To) {
        if (-not $NoBackup) {
            $backupPath = "$To.backup.$(Get-Date -Format 'yyyyMMdd-HHmmss')"
            Write-Log "Creating backup at: $backupPath"
            Copy-Item -Path $To -Destination $backupPath -Recurse -Force
        }
    } else {
        New-Item -ItemType Directory -Path $To -Force | Out-Null
    }
    
    # Copy all files from publish path to install path
    Get-ChildItem -Path $From -Recurse | ForEach-Object {
        $targetPath = $_.FullName -replace [regex]::Escape($From), $To
        
        if ($_.PSIsContainer) {
            if (-not (Test-Path $targetPath)) {
                New-Item -ItemType Directory -Path $targetPath -Force | Out-Null
            }
        } else {
            Copy-Item -Path $_.FullName -Destination $targetPath -Force
        }
    }
    
    Write-Log "Files deployed successfully"
}

function Create-AppSettings {
    param(
        [string]$InstallPath,
        [string]$DisplayName
    )

    # ONLY the per-machine identity goes in config. The domain, SQL host, and
    # notify URL all come from appsettings.<Environment>.json, which ships with
    # the binaries unchanged (spec Component 0.3). Nothing here is environment-
    # specific, so the same command works in lab.local and ap-architekten.local.
    $appSettingsPath = Join-Path $InstallPath "appsettings.Machine.json"

    Write-Log "Writing per-machine identity to $appSettingsPath"

    $appSettings = @{
        ServerIdentity = @{
            DisplayName = $DisplayName
        }
    } | ConvertTo-Json -Depth 10

    Set-Content -Path $appSettingsPath -Value $appSettings -Encoding UTF8
    Write-Log "  DisplayName: $DisplayName"
}

function Write-DpapiSecret {
    param(
        [string]$InstallPath,
        [string]$Name,
        [string]$Value
    )

    # On-prem secret store: Windows DPAPI, machine scope. The secret is readable
    # only by this machine, and NEVER appears in any appsettings file or in source.
    # Same mechanism in both environments — only the value differs (spec 0.4).
    Add-Type -AssemblyName System.Security

    $secretDir = Join-Path $env:ProgramData "SmbFileAuditMonitor\secrets"
    if (-not (Test-Path $secretDir)) {
        New-Item -ItemType Directory -Path $secretDir -Force | Out-Null
    }

    $bytes     = [System.Text.Encoding]::UTF8.GetBytes($Value)
    $protected = [System.Security.Cryptography.ProtectedData]::Protect(
        $bytes, $null, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)

    $secretPath = Join-Path $secretDir "$Name.dat"
    [System.IO.File]::WriteAllBytes($secretPath, $protected)

    # Restrict to SYSTEM + Administrators only
    icacls $secretPath /inheritance:r /grant:r "SYSTEM:(R)" "Administrators:(R)" | Out-Null

    Write-Log "Secret '$Name' protected via DPAPI (LocalMachine) at $secretPath"
}

function Set-ServiceEnvironment {
    param(
        [string]$Name,
        [string]$Environment
    )

    # DOTNET_ENVIRONMENT selects appsettings.<Environment>.json at runtime.
    # This is the ONLY switch between lab.local and ap-architekten.local.
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    Set-ItemProperty -Path $regPath -Name "Environment" `
        -Value @("DOTNET_ENVIRONMENT=$Environment") -Type MultiString

    Write-Log "Service environment set: DOTNET_ENVIRONMENT=$Environment"
}

function Set-ServicePermissions {
    param(
        [string]$ServiceAccount,
        [string]$InstallPath
    )
    
    Write-Log "Setting permissions for service account: $ServiceAccount"
    
    # Grant account read/execute on install path
    $acl = Get-Acl $InstallPath
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $ServiceAccount,
        "ReadAndExecute",
        "ContainerInherit,ObjectInherit",
        "None",
        "Allow"
    )
    $acl.AddAccessRule($rule)
    Set-Acl -Path $InstallPath -AclObject $acl
    
    Write-Log "Permissions set"
}

function Verify-Installation {
    param([string]$Name, [string]$InstallPath, [string]$Environment)

    Write-Log "Verifying installation..."

    if (-not (Test-ServiceExists $Name)) {
        throw "Service does not exist after installation"
    }

    $exePath = Join-Path $InstallPath "SmbFileAuditMonitor.WatcherService.exe"
    if (-not (Test-Path $exePath)) {
        throw "Executable not found: $exePath"
    }

    # The environment file must have shipped with the binaries — without it the
    # service has no domain or SQL host and will fail to start.
    $envSettingsPath = Join-Path $InstallPath "appsettings.$Environment.json"
    if (-not (Test-Path $envSettingsPath)) {
        throw "Environment config not found: $envSettingsPath (did you publish it with the binaries?)"
    }

    # Confirm the domain actually matches the environment we were told to install.
    $expectedDomain = if ($Environment -eq "Production") { "ap-architekten.local" } else { "lab.local" }
    $envJson = Get-Content $envSettingsPath -Raw | ConvertFrom-Json
    $actualDomain = $envJson.ActiveDirectory.DomainName
    if ($actualDomain -ne $expectedDomain) {
        Write-Log "Config domain '$actualDomain' does not match expected '$expectedDomain' for $Environment" "WARN"
    } else {
        Write-Log "Domain confirmed: $actualDomain"
    }

    # Warn if this host isn't actually joined to that domain — the usual cause of
    # a silent auth failure after deployment.
    try {
        $joinedDomain = (Get-CimInstance Win32_ComputerSystem).Domain
        if ($joinedDomain -notlike "*$expectedDomain*") {
            Write-Log "This host is joined to '$joinedDomain' but config targets '$expectedDomain'" "WARN"
        }
    } catch { }

    $secretPath = Join-Path $env:ProgramData "SmbFileAuditMonitor\secrets\NotifyApiKey.dat"
    if (-not (Test-Path $secretPath)) {
        throw "DPAPI secret not found: $secretPath"
    }

    Write-Log "Installation verified successfully" 
    Write-Log ""
    Write-Log "Next steps:"
    Write-Log "  1. Verify NTFS SACLs on monitored shares (see GPO_AUDIT_CONFIGURATION.md)"
    Write-Log "  2. Add ONLY this service account to 'Event Log Readers' on this server"
    Write-Log "     (scoped to the service account, not general IT staff - see spec section on scrubbing)"
    Write-Log "     NOTE: this narrows routine access; it does not affect Domain Admins, who retain"
    Write-Log "     inherent Security-log access regardless (see spec Component 10.11)."
    Write-Log "     NOTE: this narrows routine access; it does not affect Domain Admins, who retain"
    Write-Log "     inherent Security-log access regardless (see spec Component 10.11)."
    Write-Log "  3. Grant service account SQL role_watcher membership on the $Environment SQL host" 
    Write-Log "  4. Start the service: Start-Service -Name $Name"
    Write-Log "  5. Monitor logs in Event Viewer: Application & Services Logs > SmbFileAuditMonitor"
}

# ============================================================================
# Main
# ============================================================================

try {
    Write-Log "SMB File Audit Monitor — Watcher Service Installer"
    Write-Log ""
    
    # Check elevation
    if (-not (Test-Administrator)) {
        throw "This script must be run as Administrator"
    }
    
    # Handle uninstall
    if ($Uninstall) {
        Write-Log "Uninstall mode"
        Uninstall-Service $ServiceName
        Write-Log "Uninstall completed"
        exit 0
    }
    
    # Validate parameters
    if (-not (Test-Path $PublishPath)) {
        throw "PublishPath does not exist: $PublishPath"
    }
    
    if (-not (Test-Path (Join-Path $PublishPath "SmbFileAuditMonitor.WatcherService.exe"))) {
        throw "Executable not found in PublishPath: $(Join-Path $PublishPath 'SmbFileAuditMonitor.WatcherService.exe')"
    }
    
    Write-Log "Configuration:"
    Write-Log "  ServiceName: $ServiceName"
    Write-Log "  PublishPath: $PublishPath"
    Write-Log "  InstallPath: $InstallPath"
    Write-Log "  DisplayName: $DisplayName"
    Write-Log "  ServiceAccount: $ServiceAccount"
    Write-Log ""
    
    # Steps
    Deploy-Files -From $PublishPath -To $InstallPath
    Create-AppSettings -InstallPath $InstallPath -DisplayName $DisplayName
    Write-DpapiSecret -InstallPath $InstallPath -Name "NotifyApiKey" -Value $WebAppApiKey
    Set-ServicePermissions -ServiceAccount $ServiceAccount -InstallPath $InstallPath
    
    $exePath = Join-Path $InstallPath "SmbFileAuditMonitor.WatcherService.exe"
    Install-Service -Name $ServiceName `
                    -DisplayName "SMB File Audit Monitor — $DisplayName" `
                    -BinaryPath $exePath `
                    -Account $ServiceAccount
    
    Set-ServiceEnvironment -Name $ServiceName -Environment $Environment

    Verify-Installation -Name $ServiceName -InstallPath $InstallPath -Environment $Environment
    
    Write-Log ""
    Write-Log "Installation completed successfully!"
    
} catch {
    Write-Log "FATAL ERROR: $_" "ERROR"
    Write-Log "Installation failed. Please review the errors above." "ERROR"
    exit 1
}
