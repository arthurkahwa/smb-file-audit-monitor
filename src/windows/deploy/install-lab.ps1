<#
.SYNOPSIS
    Einmalige Installation des Watcher-Dienstes in einer Testumgebung (Lab) über install-service.ps1.

.DESCRIPTION
    Liest die Umgebungswerte aus einem nicht versionierten Manifest (Standard: lab.manifest.psd1 neben diesem Skript,
    Vorlage lab.manifest.example.psd1), fragt fehlende Pflichtwerte nach und ruft install-service.ps1 auf.

    Geheimnisse stehen nie im Manifest; das Skript lehnt ein Manifest mit Passwort- oder Schlüsselfeldern ab.
    Abgefragt werden (als SecureString):
      - das Passwort des Dienstkontos (nicht bei LocalSystem und gMSA),
      - das Passwort des SQL-Logins des Watchers,
      - die HMAC-Schlüssel nur, wenn GenerateHmacKeys = $false; sonst erzeugt das Skript für diesen einen Server
        zufällige Schlüssel (nur Lab: in Produktion müssen die Schlüssel auf allen Watchern gleich sein, dort
        install-service.ps1 direkt verwenden). Vorhandene Schlüssel ersetzt install-service.ps1 nur mit
        -ReplaceSecrets, ein zweiter Lauf ändert die Pseudonyme also nicht.

    Manifest-Schlüssel (alle optional; fehlende Pflichtwerte werden nachgefragt):
      ServiceAccount          Pflicht. Dienstkonto, z. B. DOMAENE\svc-watcher, DOMAENE\gmsa-watcher$ oder LocalSystem.
      SqlServer               Pflicht. SQL-Server mit Port, z. B. sqlserver.domaene.example,1433.
      Database                Standard FileAuditDb.
      SqlLogin                Standard sfam_watcher (SQL-Login aus sql\lab-prepare-watcher.sql).
      TrustServerCertificate  Standard $false; $true nur bei selbstsigniertem Zertifikat des SQL-Servers (Lab).
      Environment             Standard Development (DOTNET_ENVIRONMENT des Dienstes).
      PublishPath             Standard watcher (relativ zu diesem Skript): self-contained veröffentlichter Dienst.
      StartService            Standard $true.
      GenerateHmacKeys        Standard $true (siehe oben).

.PARAMETER ManifestPath
    Pfad des Manifests. Fehlt die Datei, werden alle Pflichtwerte nachgefragt.

.PARAMETER InstallScript
    Pfad von install-service.ps1 (Standard: neben diesem Skript).

.EXAMPLE
    .\install-lab.ps1 -WhatIf
    .\install-lab.ps1
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ManifestPath,
    [string]$InstallScript
)

Set-StrictMode -Version Latest

$script:ManifestKeys = @('ServiceAccount', 'SqlServer', 'Database', 'SqlLogin', 'TrustServerCertificate', 'Environment',
    'PublishPath', 'StartService', 'GenerateHmacKeys')
$script:ManifestDefaults = @{
    Database               = 'FileAuditDb'
    SqlLogin               = 'sfam_watcher'
    TrustServerCertificate = $false
    Environment            = 'Development'
    PublishPath            = 'watcher'
    StartService           = $true
    GenerateHmacKeys       = $true
}
$script:RequiredKeys = @('ServiceAccount', 'SqlServer')

function Read-LabValue {
    param([Parameter(Mandatory = $true)][string]$Name)
    return Read-Host -Prompt $Name
}

function Read-LabSecret {
    param([Parameter(Mandatory = $true)][string]$Name)
    return Read-Host -Prompt $Name -AsSecureString
}

function Read-LabManifest {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @{} }
    $data = Import-PowerShellDataFile -LiteralPath $Path
    $result = @{}
    foreach ($key in $data.Keys) {
        if ($script:ManifestKeys -contains $key) { $result[$key] = $data[$key]; continue }
        if ($key -match '(?i)passw|kennw|secret|geheim|hmac|key$|token|credential') {
            throw "Manifest '$Path': '$key' sieht nach einem Geheimnis aus. Geheimnisse gehören nicht ins Manifest, sie werden abgefragt."
        }
        throw "Manifest '$Path': Schlüssel '$key' ist unbekannt (zulässig: $($script:ManifestKeys -join ', '))."
    }
    return $result
}

function Resolve-LabSettings {
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][hashtable]$Manifest)
    $settings = @{}
    foreach ($k in $script:ManifestDefaults.Keys) { $settings[$k] = $script:ManifestDefaults[$k] }
    foreach ($k in $Manifest.Keys) { $settings[$k] = $Manifest[$k] }
    foreach ($k in $script:RequiredKeys) {
        if (-not $settings.ContainsKey($k) -or [string]::IsNullOrWhiteSpace([string]$settings[$k])) {
            $value = Read-LabValue -Name $k
            if ([string]::IsNullOrWhiteSpace($value)) { throw "Wert für $k fehlt." }
            $settings[$k] = $value.Trim()
        }
    }
    foreach ($k in 'TrustServerCertificate', 'StartService', 'GenerateHmacKeys') { $settings[$k] = [bool]$settings[$k] }
    return $settings
}

function New-LabConnectionString {
    param([Parameter(Mandatory = $true)][hashtable]$Settings)
    foreach ($k in 'SqlServer', 'Database', 'SqlLogin') {
        $v = [string]$Settings[$k]
        if ([string]::IsNullOrWhiteSpace($v) -or $v -match '[;=''"]') { throw "Ungültiger Wert für ${k}: '$v'." }
    }
    $trust = if ($Settings.TrustServerCertificate) { 'True' } else { 'False' }
    return "Server=$($Settings.SqlServer);Database=$($Settings.Database);User ID=$($Settings.SqlLogin);Encrypt=True;TrustServerCertificate=$trust"
}

function New-RandomHmacKey {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $secure = New-Object System.Security.SecureString
    try {
        foreach ($c in [Convert]::ToBase64String($bytes).ToCharArray()) { $secure.AppendChar($c) }
    }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
    $secure.MakeReadOnly()
    return $secure
}

function Test-AccountNeedsPassword {
    param([Parameter(Mandatory = $true)][string]$Account)
    if (@('LocalSystem', 'SYSTEM', 'NT AUTHORITY\SYSTEM', '.\LocalSystem') -contains $Account) { return $false }
    return -not $Account.EndsWith('$')
}

function Get-LabInstallParameters {
    param([Parameter(Mandatory = $true)][hashtable]$Settings, [Parameter(Mandatory = $true)][string]$ScriptRoot)
    $publish = [string]$Settings.PublishPath
    if (-not [System.IO.Path]::IsPathRooted($publish)) { $publish = [System.IO.Path]::Combine($ScriptRoot, $publish) }

    $p = @{
        PublishPath      = $publish
        Environment      = $Settings.Environment
        ServiceAccount   = $Settings.ServiceAccount
        ConnectionString = New-LabConnectionString -Settings $Settings
    }
    if (Test-AccountNeedsPassword -Account $Settings.ServiceAccount) {
        $p.ServiceAccountPassword = Read-LabSecret -Name 'ServiceAccountPassword'
    }
    $p.SqlPassword = Read-LabSecret -Name 'SqlPassword'
    if ($Settings.GenerateHmacKeys) {
        $p.SubjectKeyHmac = New-RandomHmacKey
        $p.EventKeyHmac = New-RandomHmacKey
    }
    else {
        $p.SubjectKeyHmac = Read-LabSecret -Name 'SubjectKeyHmac'
        $p.EventKeyHmac = Read-LabSecret -Name 'EventKeyHmac'
    }
    if ($Settings.StartService) { $p.StartService = $true }
    return $p
}

function Invoke-LabInstall {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$InstallScript, [Parameter(Mandatory = $true)][hashtable]$Parameters)
    if (-not (Test-Path -LiteralPath $InstallScript -PathType Leaf)) { throw "install-service.ps1 nicht gefunden: $InstallScript" }
    $global:LASTEXITCODE = 0
    $common = @{}
    if ($WhatIfPreference) { $common.WhatIf = $true }
    if ($PSBoundParameters.ContainsKey('Verbose')) { $common.Verbose = $PSBoundParameters['Verbose'] }
    & $InstallScript @Parameters @common
    if ($LASTEXITCODE -ne 0) { throw "install-service.ps1 ist mit Exitcode $LASTEXITCODE fehlgeschlagen." }
}

# Beim Dot-Sourcing (Pester) nur die Funktionen laden
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $ErrorActionPreference = 'Stop'
    if (-not $ManifestPath) { $ManifestPath = Join-Path $PSScriptRoot 'lab.manifest.psd1' }
    if (-not $InstallScript) { $InstallScript = Join-Path $PSScriptRoot 'install-service.ps1' }
    if (Test-Path -LiteralPath $ManifestPath -PathType Leaf) { Write-Host "[install-lab] Manifest: $ManifestPath" }
    else { Write-Host "[install-lab] Kein Manifest unter $ManifestPath, fehlende Werte werden abgefragt." }

    $settings = Resolve-LabSettings -Manifest (Read-LabManifest -Path $ManifestPath)
    $installParams = Get-LabInstallParameters -Settings $settings -ScriptRoot $PSScriptRoot
    $common = @{}
    if ($WhatIfPreference) { $common.WhatIf = $true }
    if ($PSBoundParameters.ContainsKey('Verbose')) { $common.Verbose = $PSBoundParameters['Verbose'] }
    Invoke-LabInstall -InstallScript $InstallScript -Parameters $installParams @common

    if (-not $WhatIfPreference) {
        Get-Service -Name SmbFileAuditMonitor -ErrorAction SilentlyContinue | Format-List Name, Status, StartType
    }
}
catch {
    Write-Host "[install-lab] FEHLER: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
