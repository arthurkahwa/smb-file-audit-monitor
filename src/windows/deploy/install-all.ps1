<#
.SYNOPSIS
    Unbeaufsichtigter Gesamtinstaller von SmbFileAuditMonitor: einzige Eingabe ist das Bereitstellungsmanifest.

.DESCRIPTION
    Läuft lokal auf jedem Windows-Host der Umgebung (als Administrator mit Rechten zum Anlegen von gMSAs und mit
    sysadmin auf dem SQL Server über die eigene Windows-Anmeldung) und installiert die Rollen, die das Manifest diesem
    Host zuweist (Vergleich mit dem Rechnernamen). Dieselben Dateien und derselbe Ablauf gelten für Test- und
    Produktionsumgebung; nur das Manifest unterscheidet sich. Kein Schritt fragt nach, kein Passwort wird verwendet:
    Dienste und App-Pool laufen unter gMSAs, die Datenbank wird mit Integrated Security angesprochen.

    Ablauf (jeder Schritt prüft zuerst den Ist-Zustand; ein zweiter Lauf ändert nichts):
      1. Vorprüfung: Administrator, Manifest, Kit-Inhalt, KDS-Stammschlüssel.
      2. AD: gMSAs (Watcher, Web-App) anlegen bzw. diesen Host als Abrufberechtigten ergänzen, auf dem Host
         installieren; SPN HTTP/<Hostname> am Web-App-gMSA; auf Domänencontrollern die Benutzerrechte der gMSAs in der
         Default Domain Controllers Policy.
      3. Datenbank (nur Web-Host): init-database.sql und alle Migrationen (idempotent), Windows-Logins der gMSAs mit
         role_webapp bzw. role_watcher; für jeden Dateiserver Server-Zeile, Bindung an den Watcher-Login, Freigaben.
      4. Dateiserver: Überwachungsrichtlinie, Security-Log-Größe, SACL der Freigaben, Watcher-Dienst über
         install-service.ps1 (gMSA, Integrated Security, HMAC-Schlüssel nur beim ersten Watcher erzeugt).
      5. Web-App: HTTPS-Zertifikat (vorhanden oder von der Unternehmens-CA), Programmdateien, web.config,
         Secret-Store (JwtSigningKey), App-Pool unter dem gMSA, Site mit SNI-Bindung, Windows-Authentifizierung,
         Firewall-Regel.
      6. Rauchprüfung: Dienst läuft, Heartbeat in der Datenbank, /health/ready liefert 200, Seiten verlangen Anmeldung.
         Schlägt sie nach einer Aktualisierung fehl, werden die Programmdateien des letzten erfolgreichen Stands
         zurückgespielt (Datenbankschema ist nur vorwärts: Migrationen sind additiv und idempotent).

    Kit-Aufbau (build-kit.sh): install-all.ps1, install-service.ps1, lib\*.ps1, watcher\, webapp\, sql\init-database.sql,
    sql\migrations\*.sql, Manifest.

.PARAMETER ManifestPath
    Bereitstellungsmanifest (siehe deployment.example.psd1). Enthält nie Geheimnisse.

.PARAMETER Uninstall
    Entfernt Web-App und Watcher dieses Hosts (Datenbank, Ledger, gMSAs und SACL bleiben). Mit -PurgeData auch Daten,
    Spool und Geheimnisse der Dienste.

.PARAMETER Rollback
    Spielt die Programmdateien des letzten erfolgreich geprüften Stands erneut ein.

.PARAMETER SkipSmokeTest
    Rauchprüfung auslassen (nur zur Fehlersuche).

.EXAMPLE
    .\install-all.ps1 -ManifestPath .\deployment.lab.psd1
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Install')]
param(
    [Parameter(Mandatory = $false)][string]$ManifestPath,
    [Parameter(ParameterSetName = 'Uninstall')][switch]$Uninstall,
    [Parameter(ParameterSetName = 'Uninstall')][switch]$PurgeData,
    [Parameter(ParameterSetName = 'Rollback')][switch]$Rollback,
    [Parameter(ParameterSetName = 'Install')][switch]$SkipSmokeTest
)

Set-StrictMode -Version Latest

$script:KitRoot = $PSScriptRoot
foreach ($lib in 'sql', 'ad', 'fileserver', 'webapp') { . (Join-Path (Join-Path $PSScriptRoot 'lib') "$lib.ps1") }

$script:TopKeys = @('Name', 'Environment', 'Sql', 'Accounts', 'WebApp', 'FileServers', 'LogDirectory')
$script:SectionKeys = @{
    Sql      = @('Server', 'Database', 'TrustServerCertificate')
    Accounts = @('WebAppGmsa')
    WebApp   = @('ComputerName', 'HostName', 'HttpsPort', 'CertificateTemplate', 'SiteName', 'AppPoolName', 'InstallPath', 'DigestStorageTarget')
}
$script:FileServerKeys = @('ComputerName', 'DisplayName', 'WatcherGmsa', 'Shares', 'EnableFileShareAuditing')
$script:Required = @('Name', 'Environment', 'Sql.Server', 'Sql.Database', 'Accounts.WebAppGmsa',
    'WebApp.ComputerName', 'WebApp.HostName', 'WebApp.DigestStorageTarget')
# %ProgramData% fehlt nur außerhalb von Windows (Pester auf macOS/Linux)
$script:ProgramDataBase = if ($env:ProgramData) { $env:ProgramData } else { [System.IO.Path]::GetTempPath() }
$script:ProgramData = Join-Path $script:ProgramDataBase 'SmbFileAuditMonitor'
# Installer-Daten (letzter geprüfter Stand, Sicherungen) bewusst NICHT unter %ProgramData%\SmbFileAuditMonitor: dort hat
# das Watcher-Konto Vollzugriff und könnte ein Unterverzeichnis austauschen. Eigenes Verzeichnis nur für SYSTEM/Administratoren.
$script:DeployRoot = Join-Path $script:ProgramDataBase 'SmbFileAuditMonitor-Deploy'
$script:WebDataRoot = Join-Path $script:ProgramDataBase 'SmbFileAuditMonitor-WebApp'
$script:TrustedSids = @('S-1-5-18', 'S-1-5-32-544')
# Rechte, die Schreiben/Anlegen/Löschen/Rechteänderung erlauben (inkl. GENERIC_ALL/GENERIC_WRITE)
$script:WriteMask = 0x500D0156
$script:ServiceName = 'SmbFileAuditMonitor'

function Write-Step { param([string]$Text) Write-Host ''; Write-Host "=== $Text ===" }
function Write-Info { param([string]$Text) Write-Host "[install-all] $Text" }

# ----------------------------------------------------------------------------
# Manifest
# ----------------------------------------------------------------------------

function Assert-NoSecretKey {
    param([string]$Key, [string]$Where)
    if ($Key -match '(?i)passw|kennw|secret|geheim|hmac|token|credential|pwd') {
        throw "Manifest: '$Where$Key' sieht nach einem Geheimnis aus. Geheimnisse gehören nie ins Manifest."
    }
}

function Assert-KnownKeys {
    param([System.Collections.IDictionary]$Table, [string[]]$Allowed, [string]$Where)
    foreach ($k in $Table.Keys) {
        Assert-NoSecretKey -Key $k -Where $Where
        if ($Allowed -notcontains $k) { throw "Manifest: Schlüssel '$Where$k' ist unbekannt (zulässig: $($Allowed -join ', '))." }
    }
}

function Read-DeploymentManifest {
    <# Liest und prüft das Manifest; ergänzt Standardwerte. #>
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Manifest nicht gefunden: $Path" }
    $m = Import-PowerShellDataFile -LiteralPath $Path
    Assert-KnownKeys -Table $m -Allowed $script:TopKeys -Where ''
    foreach ($s in $script:SectionKeys.Keys) {
        if (-not $m.ContainsKey($s) -or $m[$s] -isnot [hashtable]) { throw "Manifest: Abschnitt '$s' fehlt." }
        Assert-KnownKeys -Table $m[$s] -Allowed $script:SectionKeys[$s] -Where "$s."
    }
    if (-not $m.ContainsKey('FileServers') -or @($m.FileServers).Count -eq 0) { throw "Manifest: 'FileServers' braucht mindestens einen Eintrag." }
    $servers = @()
    foreach ($fs in @($m.FileServers)) {
        if ($fs -isnot [hashtable]) { throw "Manifest: Einträge in 'FileServers' müssen Hashtables sein." }
        Assert-KnownKeys -Table $fs -Allowed $script:FileServerKeys -Where 'FileServers[].'
        foreach ($k in 'ComputerName', 'WatcherGmsa', 'Shares') { if (-not $fs.ContainsKey($k) -or -not $fs[$k]) { throw "Manifest: 'FileServers[].$k' fehlt (je Dateiserver ein eigenes gMSA)." } }
        if (-not $fs.ContainsKey('DisplayName') -or -not $fs.DisplayName) { $fs.DisplayName = $fs.ComputerName }
        if (-not $fs.ContainsKey('EnableFileShareAuditing')) { $fs.EnableFileShareAuditing = $false }
        $fs.Shares = @($fs.Shares)
        $servers += $fs
    }
    $m.FileServers = $servers
    $seen = @{}
    foreach ($fs in $servers) {
        $g = [string]$fs.WatcherGmsa
        [void](Get-GmsaLogonName -NetBiosDomain 'X' -Name $g)
        if ($seen.ContainsKey($g.ToLowerInvariant())) { throw "Manifest: Watcher-gMSA '$g' ist mehreren Dateiservern zugeordnet; je Dateiserver ein eigenes gMSA." }
        if ($m.ContainsKey('Accounts') -and $g -ieq [string]$m.Accounts.WebAppGmsa) { throw "Manifest: Watcher-gMSA '$g' entspricht dem Web-App-gMSA sfam-web; getrennte Konten verwenden." -replace 'sfam-web', $g }
        $seen[$g.ToLowerInvariant()] = $true
    }
    foreach ($r in $script:Required) {
        $parts = $r.Split('.')
        $v = if ($parts.Count -eq 1) { $m[$parts[0]] } else { $m[$parts[0]][$parts[1]] }
        if ([string]::IsNullOrWhiteSpace([string]$v)) { throw "Manifest: Pflichtwert '$r' fehlt." }
    }
    if (@('Production', 'Development') -notcontains $m.Environment) { throw "Manifest: Environment muss Production oder Development sein." }
    if (-not $m.Sql.ContainsKey('TrustServerCertificate')) { $m.Sql.TrustServerCertificate = $false }
    [void](New-IntegratedConnectionString -Server $m.Sql.Server -Database $m.Sql.Database)
    $w = $m.WebApp
    if (-not $w.ContainsKey('HttpsPort')) { $w.HttpsPort = 443 }
    if (-not $w.ContainsKey('SiteName') -or -not $w.SiteName) { $w.SiteName = 'SmbFileAuditMonitor' }
    if (-not $w.ContainsKey('AppPoolName') -or -not $w.AppPoolName) { $w.AppPoolName = $w.SiteName }
    if (-not $w.ContainsKey('InstallPath') -or -not $w.InstallPath) { $w.InstallPath = 'C:\inetpub\SmbFileAuditMonitor' }
    if (-not $w.ContainsKey('CertificateTemplate')) { $w.CertificateTemplate = '' }
    if ($w.HostName -notmatch '^[A-Za-z0-9.-]+$') { throw "Manifest: WebApp.HostName '$($w.HostName)' ist ungültig." }
    if (-not $m.ContainsKey('LogDirectory') -or $null -eq $m.LogDirectory) { $m.LogDirectory = '' }
    return $m
}

function Get-HostRoles {
    <# Rollen dieses Hosts laut Manifest. #>
    param([Parameter(Mandatory = $true)][hashtable]$Manifest, [Parameter(Mandatory = $true)][string]$ComputerName)
    $web = ($Manifest.WebApp.ComputerName -ieq $ComputerName)
    $fs = @($Manifest.FileServers | Where-Object { $_.ComputerName -ieq $ComputerName }) | Select-Object -First 1
    if (-not $web -and -not $fs) { throw "Host $ComputerName kommt im Manifest weder als WebApp.ComputerName noch als Dateiserver vor." }
    return [pscustomobject]@{ WebApp = [bool]$web; FileServer = $fs }
}

function Get-WebAppPublicUrl {
    <# Öffentliche Adresse der Web-App (https://<Hostname>[:Port]/). #>
    param([Parameter(Mandatory = $true)][hashtable]$Manifest)
    $port = [int]$Manifest.WebApp.HttpsPort
    if ($port -eq 443) { return "https://$($Manifest.WebApp.HostName)/" }
    return "https://$($Manifest.WebApp.HostName):$port/"
}

function Get-WatcherKeyDecision {
    <#
        HMAC-Schlüssel müssen auf allen Watchern gleich sein. Erzeugt werden sie nur für den ersten Watcher der
        Umgebung; laufen schon andere Watcher, würden neue Schlüssel andere Pseudonyme erzeugen -> Abbruch.
    #>
    param([Parameter(Mandatory = $true)][bool]$KeysPresent, [Parameter(Mandatory = $true)][int]$OtherWatchersWithHeartbeat)
    if ($KeysPresent) { return 'Keep' }
    if ($OtherWatchersWithHeartbeat -eq 0) { return 'Generate' }
    return 'Refuse'
}

function New-RandomBase64Key {
    param([int]$Bytes = 32)
    $b = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    $s = New-Object System.Security.SecureString
    try { foreach ($c in [Convert]::ToBase64String($b).ToCharArray()) { $s.AppendChar($c) } } finally { [Array]::Clear($b, 0, $b.Length) }
    $s.MakeReadOnly()
    return $s
}

# ----------------------------------------------------------------------------
# Schritte
# ----------------------------------------------------------------------------

function Get-DomainContext {
    Import-Module ActiveDirectory -ErrorAction Stop
    $d = Get-ADDomain
    return [pscustomobject]@{ DnsDomain = $d.DNSRoot; NetBios = $d.NetBIOSName; Dn = $d.DistinguishedName }
}

function Invoke-AdStep {
    param($Manifest, $Roles, $Domain, $Changes)
    Assert-KdsRootKey
    $isDc = Test-DomainControllerHost
    Initialize-DeployDirectory -Path $script:DeployRoot
    $backup = Join-Path $script:DeployRoot 'policy-backup'
    $gmsas = @()
    if ($Roles.FileServer) { $gmsas += @{ Name = $Roles.FileServer.WatcherGmsa; Rights = @('SeServiceLogonRight', 'SeSecurityPrivilege') } }
    if ($Roles.WebApp) { $gmsas += @{ Name = $Manifest.Accounts.WebAppGmsa; Rights = @('SeBatchLogonRight') } }
    foreach ($g in $gmsas) {
        if (Set-GmsaAccount -Name $g.Name -DnsDomain $Domain.DnsDomain -ComputerName $env:COMPUTERNAME) { $Changes.Add("gMSA $($g.Name) angelegt/berechtigt") }
        if (Install-GmsaOnHost -Name $g.Name) { $Changes.Add("gMSA $($g.Name) auf dem Host installiert") }
        $sid = Get-AccountSid -Account (Get-GmsaLogonName -NetBiosDomain $Domain.NetBios -Name $g.Name)
        $local = @($g.Rights)
        if ($isDc) {
            # Rechte, die die DC-Richtlinie festlegt, nur dort ergänzen; nicht festgelegte wirken lokal
            $local = @(Get-DcPolicyUndefinedRights -DnsDomain $Domain.DnsDomain -Rights $g.Rights)
            $defined = @($g.Rights | Where-Object { $local -notcontains $_ })
            if ($defined.Count -gt 0 -and (Set-DcPolicyUserRights -DnsDomain $Domain.DnsDomain -Sid $sid -Rights $defined -Present $true -BackupDirectory $backup)) {
                $Changes.Add("Benutzerrechte $($defined -join ', ') für $($g.Name) in der Default Domain Controllers Policy")
            }
        }
        # Die lokalen Rechte des Watcher-Kontos vergibt install-service.ps1; das Web-App-gMSA braucht Als Batchauftrag anmelden
        if ($g.Name -eq $Manifest.Accounts.WebAppGmsa) {
            foreach ($r in $local) { if (Grant-LocalUserRight -Right $r -Sid $sid) { $Changes.Add("Benutzerrecht $r lokal für $($g.Name)") } }
        }
    }
    if ($Roles.WebApp) {
        $acct = Get-GmsaLogonName -NetBiosDomain $Domain.NetBios -Name $Manifest.Accounts.WebAppGmsa
        if (Set-ServicePrincipalName -Spn "HTTP/$($Manifest.WebApp.HostName)" -Account $acct) { $Changes.Add("SPN HTTP/$($Manifest.WebApp.HostName) registriert") }
    }
}

function Get-ConnectionStrings {
    param($Manifest)
    $trust = [bool]$Manifest.Sql.TrustServerCertificate
    return [pscustomobject]@{
        Master   = New-IntegratedConnectionString -Server $Manifest.Sql.Server -Database 'master' -TrustServerCertificate $trust -ApplicationName 'SmbFileAuditMonitor.Installer'
        Database = New-IntegratedConnectionString -Server $Manifest.Sql.Server -Database $Manifest.Sql.Database -TrustServerCertificate $trust -ApplicationName 'SmbFileAuditMonitor.Installer'
        Service  = New-IntegratedConnectionString -Server $Manifest.Sql.Server -Database $Manifest.Sql.Database -TrustServerCertificate $trust
    }
}

function Invoke-DatabaseStep {
    param($Manifest, $Domain, $Cs, $Changes)
    Install-DatabaseSchema -MasterConnectionString $Cs.Master -SqlRoot (Join-Path $script:KitRoot 'sql')
    $web = Get-GmsaLogonName -NetBiosDomain $Domain.NetBios -Name $Manifest.Accounts.WebAppGmsa
    if (Grant-WindowsLoginRole -MasterConnectionString $Cs.Master -DatabaseConnectionString $Cs.Database -Database $Manifest.Sql.Database -Login $web -Role role_webapp) { $Changes.Add("SQL: $web in role_webapp") }
    # Je Dateiserver ein eigener Watcher-Login; jede Server-Zeile wird nur an den Login ihres eigenen Servers gebunden
    foreach ($fs in $Manifest.FileServers) {
        $watch = Get-GmsaLogonName -NetBiosDomain $Domain.NetBios -Name $fs.WatcherGmsa
        if (Grant-WindowsLoginRole -MasterConnectionString $Cs.Master -DatabaseConnectionString $Cs.Database -Database $Manifest.Sql.Database -Login $watch -Role role_watcher) { $Changes.Add("SQL: $watch in role_watcher") }
    }
}

function Invoke-FileServerStep {
    param($Manifest, $Fs, $Domain, $Cs, $Changes)
    foreach ($c in (Set-FileServerAuditPolicy -EnableFileShareAuditing ([bool]$Fs.EnableFileShareAuditing))) { $Changes.Add($c) }
    $shares = Resolve-MonitoredShares -ComputerName $env:COMPUTERNAME -ShareNames $Fs.Shares
    foreach ($s in $shares) { if (Set-ShareSacl -Path $s.LocalPath) { $Changes.Add("SACL an $($s.LocalPath) ergänzt") } }

    $login = Get-GmsaLogonName -NetBiosDomain $Domain.NetBios -Name $Fs.WatcherGmsa
    foreach ($c in (Register-FileServerRow -DatabaseConnectionString $Cs.Database -MachineName $env:COMPUTERNAME.ToUpperInvariant() `
                -DisplayName $Fs.DisplayName -Login $login -Shares $shares)) { $Changes.Add("SQL: $c") }

    # Ein SQL-Passwort aus einer früheren Installation mit SQL-Login würde Integrated Security stören
    $secrets = Join-Path $script:ProgramData 'secrets'
    $legacy = Join-Path $secrets 'sql.password.secret'
    if (Test-Path -LiteralPath $legacy) { Remove-Item -LiteralPath $legacy -Force; $Changes.Add('Veraltetes Geheimnis Sql.Password entfernt') }

    $keysPresent = (Test-Path -LiteralPath (Join-Path $secrets 'privacy.subjectkeyhmac.secret')) -and (Test-Path -LiteralPath (Join-Path $secrets 'privacy.eventkeyhmac.secret'))
    $others = @(Invoke-SqlBatch -ConnectionString $Cs.Database -Parameters @{ Machine = $env:COMPUTERNAME.ToUpperInvariant() } -Sql @'
SELECT COUNT(*) AS N FROM dbo.MonitoredServers WHERE MachineName <> @Machine AND LastHeartbeatOn IS NOT NULL;
'@)[0].N
    $decision = Get-WatcherKeyDecision -KeysPresent $keysPresent -OtherWatchersWithHeartbeat ([int]$others)
    if ($decision -eq 'Refuse') {
        throw 'Auf diesem Dateiserver fehlen die HMAC-Schlüssel, andere Watcher der Umgebung laufen bereits. Neue Schlüssel würden andere Pseudonyme erzeugen; die Schlüssel eines vorhandenen Watchers müssen übernommen werden (siehe README, Abschnitt Mehrere Dateiserver).'
    }

    $params = @{
        PublishPath      = (Join-Path $script:KitRoot 'watcher')
        Environment      = $Manifest.Environment
        DisplayName      = $Fs.DisplayName
        ServiceAccount   = $login
        ConnectionString = $Cs.Service
        StartService     = $true
    }
    if ($Manifest.LogDirectory) { $params.LogDirectory = $Manifest.LogDirectory }
    if ($decision -eq 'Generate') {
        $params.SubjectKeyHmac = New-RandomBase64Key
        $params.EventKeyHmac = New-RandomBase64Key
        $Changes.Add('HMAC-Schlüssel für den ersten Watcher erzeugt')
    }
    $before = (Get-CimInstance Win32_Service -Filter "Name='$($script:ServiceName)'" -ErrorAction SilentlyContinue)
    $global:LASTEXITCODE = 0
    & (Join-Path $script:KitRoot 'install-service.ps1') @params
    if ($LASTEXITCODE -ne 0) { throw "install-service.ps1 ist mit Exitcode $LASTEXITCODE fehlgeschlagen." }
    $after = Get-CimInstance Win32_Service -Filter "Name='$($script:ServiceName)'"
    if (-not $before -or $before.StartName -ne $after.StartName -or $before.State -ne $after.State) { $Changes.Add("Watcher-Dienst ($($after.StartName), $($after.State))") }
}

function Get-RequiredIisFeatures {
    <# IIS-Features der Web-App; Web-WebSockets ist für den SignalR-Live-Feed nötig (#82), sonst fällt er auf Long Polling zurück. #>
    return @('Web-Server', 'Web-Windows-Auth', 'Web-WebSockets', 'Web-Mgmt-Console')
}

function Test-NegotiateOffersWebSockets {
    <# $true, wenn die SignalR-Negotiate-Antwort den Transport WebSockets anbietet. #>
    param([string]$Json)
    try { $o = $Json | ConvertFrom-Json -ErrorAction Stop } catch { return $false }
    if (-not $o -or -not $o.PSObject.Properties['availableTransports']) { return $false }
    return @($o.availableTransports | Where-Object { $_.transport -eq 'WebSockets' }).Count -gt 0
}

function Invoke-WebAppStep {
    param($Manifest, $Domain, $Cs, $Changes)
    Import-Module WebAdministration -ErrorAction Stop
    $w = $Manifest.WebApp
    $features = Get-RequiredIisFeatures
    $missing = @(Get-WindowsFeature -Name $features | Where-Object { -not $_.Installed } | ForEach-Object { $_.Name })
    if ($missing.Count -gt 0) { Install-WindowsFeature -Name $missing | Out-Null; $Changes.Add("Windows-Features: $($missing -join ', ')") }
    $ancm = Join-Path $env:ProgramFiles 'IIS\Asp.Net Core Module\V2\aspnetcorev2.dll'
    if (-not (Test-Path -LiteralPath $ancm)) {
        throw 'ASP.NET Core Module V2 fehlt (Hosting Bundle). Einmalig das ASP.NET Core Hosting Bundle installieren, dann erneut ausführen.'
    }

    $cert = Get-HttpsCertificate -HostName $w.HostName -Template $w.CertificateTemplate
    if ($cert.Changed) { $Changes.Add("HTTPS-Zertifikat für $($w.HostName) ausgestellt") }

    $gmsa = Get-GmsaLogonName -NetBiosDomain $Domain.NetBios -Name $Manifest.Accounts.WebAppGmsa
    $gmsaSid = Get-AccountSid -Account $gmsa
    # Eigenes Verzeichnis neben %ProgramData%\SmbFileAuditMonitor (dort hat das Watcher-Konto Vollzugriff)
    $webData = $script:WebDataRoot
    $secrets = Join-Path $webData 'secrets'
    if (New-ProtectedDirectory -Path $webData -Grants @{ $gmsaSid = 'ReadAndExecute' }) { $Changes.Add("Verzeichnis $webData") }
    if (New-ProtectedDirectory -Path $secrets -Grants @{ $gmsaSid = 'Read' }) { $Changes.Add("Secret-Verzeichnis $secrets") }
    if (Set-WebSecretIfMissing -Directory $secrets -Name 'JwtSigningKey') { $Changes.Add('Geheimnis JwtSigningKey erzeugt') }
    foreach ($c in (Set-DigestTargetAccess -Target $w.DigestStorageTarget -Account $gmsa -Sid $gmsaSid -DnsDomain $Domain.DnsDomain)) {
        if ($c -like '*anderen Host*') { Write-Info "Hinweis: $c" } else { $Changes.Add($c) }
    }

    $payload = Join-Path $script:KitRoot 'webapp'
    Initialize-DeployDirectory -Path $script:DeployRoot
    $backup = Join-Path $script:DeployRoot 'webapp-previous'
    if (Sync-WebAppFiles -Source $payload -Target $w.InstallPath -BackupPath $backup) { $Changes.Add("Programmdateien nach $($w.InstallPath)") }
    $logs = Join-Path $w.InstallPath 'logs'
    if (-not (Test-Path -LiteralPath $logs)) { New-Item -ItemType Directory -Path $logs -Force | Out-Null }
    $vars = Get-WebAppEnvironmentVariables -Environment $Manifest.Environment -ConnectionString $Cs.Service -DnsDomain $Domain.DnsDomain `
        -DomainDn $Domain.Dn -DigestStorageTarget $w.DigestStorageTarget -SecretsDirectory $secrets -LogDirectory $Manifest.LogDirectory -PublicUrl (Get-WebAppPublicUrl -Manifest $Manifest)
    if (Write-WebConfig -TemplatePath (Join-Path $payload 'web.config') -Target $w.InstallPath -Variables $vars) { $Changes.Add('web.config') }
    $acl = Get-Acl -LiteralPath $w.InstallPath
    $hasRead = @($acl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $gmsaSid -and ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::ReadAndExecute) -eq [System.Security.AccessControl.FileSystemRights]::ReadAndExecute }).Count -gt 0
    if (-not $hasRead) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $gmsaSid), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        Set-Acl -LiteralPath $w.InstallPath -AclObject $acl
        $Changes.Add("Leserechte für $gmsa auf $($w.InstallPath)")
    }
    $logAcl = Get-Acl -LiteralPath $logs
    if (-not @($logAcl.Access | Where-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $gmsaSid -and ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Modify) -eq [System.Security.AccessControl.FileSystemRights]::Modify })) {
        $logAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $gmsaSid), 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        Set-Acl -LiteralPath $logs -AclObject $logAcl
        $Changes.Add("Schreibrechte für $gmsa auf $logs")
    }

    if (Set-WebAppPool -Name $w.AppPoolName -Identity $gmsa) { $Changes.Add("App-Pool $($w.AppPoolName) unter $gmsa") }
    if (Set-WebAppSite -Name $w.SiteName -PhysicalPath $w.InstallPath -AppPool $w.AppPoolName -HostName $w.HostName -Port ([int]$w.HttpsPort) -Thumbprint $cert.Certificate.Thumbprint) {
        $Changes.Add("IIS-Site $($w.SiteName) https://$($w.HostName):$($w.HttpsPort)")
    }
    if (Set-HttpsFirewallRule -Port ([int]$w.HttpsPort)) { $Changes.Add("Firewall TCP $($w.HttpsPort) eingehend") }
    $offline = Join-Path $w.InstallPath 'app_offline.htm'
    if (Test-Path -LiteralPath $offline) { Remove-Item -LiteralPath $offline -Force }
    $poolState = (Get-WebAppPoolState -Name $w.AppPoolName).Value
    if ($poolState -ne 'Started') {
        # WAS merkt sich eine fehlgeschlagene Anmeldung des Pool-Kontos (z. B. bevor das Batch-Recht wirkte), bis die
        # Identität geändert wird: Identität neu schreiben, dann starten
        Set-ItemProperty "IIS:\AppPools\$($w.AppPoolName)" -Name processModel.identityType -Value ApplicationPoolIdentity
        Set-ItemProperty "IIS:\AppPools\$($w.AppPoolName)" -Name processModel -Value @{ identityType = 'SpecificUser'; userName = $gmsa; password = '' }
        Start-WebAppPool -Name $w.AppPoolName
    }
    elseif ($Changes.Count -gt 0) { Restart-WebAppPool -Name $w.AppPoolName }
}

function Invoke-SmokeCheck {
    <# Rauchprüfung; liefert eine Liste der Fehler (leer = bestanden). #>
    param($Manifest, $Roles, $Cs)
    $errors = New-Object System.Collections.Generic.List[string]
    if ($Roles.FileServer) {
        $svc = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -ne 'Running') { $errors.Add('Watcher-Dienst läuft nicht.') }
        else {
            $ok = $false
            for ($i = 0; $i -lt 24 -and -not $ok; $i++) {
                $hb = Get-ServerHeartbeat -DatabaseConnectionString $Cs.Database -MachineName $env:COMPUTERNAME.ToUpperInvariant()
                if ($hb -and $hb.LastHeartbeatOn -and ($hb.NowUtc - $hb.LastHeartbeatOn).TotalSeconds -lt 120 -and $hb.DbPrincipal) { $ok = $true; Write-Info "Heartbeat ok ($($hb.DbPrincipal), $(([datetime]$hb.LastHeartbeatOn).ToString('o')))" }
                else { Start-Sleep -Seconds 5 }
            }
            if (-not $ok) { $errors.Add('Kein aktueller Heartbeat des Watchers in MonitoredServers.') }
        }
    }
    if ($Roles.WebApp) {
        $base = "https://$($Manifest.WebApp.HostName)"
        if ([int]$Manifest.WebApp.HttpsPort -ne 443) { $base += ":$($Manifest.WebApp.HttpsPort)" }
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $ready = $false
        for ($i = 0; $i -lt 30 -and -not $ready; $i++) {
            try {
                $r = Invoke-WebRequest -Uri "$base/health/ready" -UseBasicParsing -TimeoutSec 20
                if ($r.StatusCode -eq 200) { $ready = $true; Write-Info "$base/health/ready: 200" }
            }
            catch { Start-Sleep -Seconds 5 }
        }
        if (-not $ready) { $errors.Add("$base/health/ready liefert nicht 200.") }
        # #82: WebSocket-Protokoll von IIS und Transportangebot des SignalR-Hubs
        $ws = Get-WindowsFeature -Name 'Web-WebSockets'
        if (-not $ws -or -not $ws.Installed) { $errors.Add('IIS-Feature Web-WebSockets (WebSocket-Protokoll) ist nicht installiert.') }
        else {
            Write-Info 'IIS-Feature Web-WebSockets installiert'
            try {
                $neg = Invoke-WebRequest -Uri "$base/hubs/audit/negotiate?negotiateVersion=1" -Method Post -UseBasicParsing -UseDefaultCredentials -TimeoutSec 20
                if (Test-NegotiateOffersWebSockets -Json ([string]$neg.Content)) { Write-Info 'Hub-Negotiate bietet WebSockets an' }
                else { $errors.Add("$base/hubs/audit/negotiate bietet den Transport WebSockets nicht an.") }
            }
            catch {
                # Der Hub verlangt die Auditor-Rolle; ohne sie ist nur die Feature-Prüfung aussagekräftig
                Write-Info "Hub-Negotiate nicht prüfbar ($($_.Exception.Message)); Feature-Prüfung genügt."
            }
        }
        try {
            $null = Invoke-WebRequest -Uri "$base/" -UseBasicParsing -TimeoutSec 20 -MaximumRedirection 0
            $errors.Add("$base/ ist ohne Anmeldung erreichbar.")
        }
        catch {
            $code = $null
            if ($_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            if ($code -ne 401) { $errors.Add("$base/ ohne Anmeldung: erwartet 401, erhalten $code.") } else { Write-Info "$base/ ohne Anmeldung: 401 (Negotiate)" }
        }
    }
    return , $errors.ToArray()
}

function Get-UntrustedDirectoryProblems {
    <#
        Reine Prüfung eines Verzeichniszustands (Path, OwnerSid, IsReparsePoint, Rules: Sid/Rights/Type): kein
        Reparse-Point, Besitzer SYSTEM oder Administratoren, Schreib-/Anlege-/Löschrechte nur für SYSTEM und Administratoren.
    #>
    param([Parameter(Mandatory = $true)]$Directory)
    $problems = New-Object System.Collections.Generic.List[string]
    if ($Directory.IsReparsePoint) { $problems.Add("$($Directory.Path) ist ein Reparse-Point (Link/Junction).") }
    if ($script:TrustedSids -notcontains [string]$Directory.OwnerSid) { $problems.Add("$($Directory.Path) gehört $($Directory.OwnerSid), nicht SYSTEM/Administratoren.") }
    foreach ($r in @($Directory.Rules)) {
        if ([string]$r.Type -ne 'Allow' -or $script:TrustedSids -contains [string]$r.Sid) { continue }
        if (([int64]$r.Rights -band $script:WriteMask) -ne 0) { $problems.Add("$($Directory.Path): $($r.Sid) hat Schreibrechte ($($r.Rights)).") }
    }
    return $problems.ToArray()
}

function Get-DirectoryState {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force
    $acl = Get-Acl -LiteralPath $Path
    $rules = @()
    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $rules += [pscustomobject]@{ Sid = $r.IdentityReference.Value; Rights = [int64]$r.FileSystemRights; Type = [string]$r.AccessControlType }
    }
    $owner = (New-Object System.Security.Principal.NTAccount $acl.Owner).Translate([System.Security.Principal.SecurityIdentifier]).Value
    return [pscustomobject]@{
        Path = $Path; OwnerSid = $owner; Rules = $rules
        IsReparsePoint = (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    }
}

function Initialize-DeployDirectory {
    <#
        Legt das Installer-Verzeichnis mit geschützter DACL (nur SYSTEM und Administratoren, keine Vererbung, Besitzer
        Administratoren) an. Ein vorhandenes Verzeichnis muss ein echtes Verzeichnis im Besitz von SYSTEM/Administratoren
        sein (sonst Abbruch: es könnte von einem Benutzer vorab angelegt worden sein); danach wird die DACL erzwungen
        und das Ergebnis geprüft.
    #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sec.SetOwner((New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    foreach ($sid in $script:TrustedSids) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    if (-not (Test-Path -LiteralPath $Path)) {
        [void][System.IO.Directory]::CreateDirectory($Path, $sec)
    }
    else {
        $state = Get-DirectoryState -Path $Path
        if ($state.IsReparsePoint -or $script:TrustedSids -notcontains $state.OwnerSid) {
            throw "Installer-Verzeichnis $Path ist nicht vertrauenswürdig (Link oder fremder Besitzer). Prüfen und entfernen, dann erneut ausführen."
        }
        $current = Get-Acl -LiteralPath $Path
        if ((ConvertTo-ComparableSddl $current) -ne (ConvertTo-ComparableSddl $sec)) { Set-Acl -LiteralPath $Path -AclObject $sec }
    }
    $problems = @(Get-UntrustedDirectoryProblems -Directory (Get-DirectoryState -Path $Path))
    if ($problems.Count -gt 0) { throw ($problems -join ' ') }
}

function New-KitHashManifest {
    <# Relativer Pfad und SHA-256 jeder Datei unter -Root. #>
    param([Parameter(Mandatory = $true)][string]$Root)
    $base = (Resolve-Path -LiteralPath $Root).ProviderPath.TrimEnd([System.IO.Path]::DirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    $list = @()
    foreach ($f in (Get-ChildItem -LiteralPath $Root -Recurse -File -Force | Sort-Object FullName)) {
        if (($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Kit enthält einen Link: $($f.FullName)" }
        $list += [pscustomobject]@{ Path = $f.FullName.Substring($base.Length); Sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash }
    }
    return , $list
}

function Test-KitHashManifest {
    <# Vergleicht -Root mit dem Prüfsummen-Manifest; liefert die Abweichungen (leer = unverändert). #>
    param([Parameter(Mandatory = $true)][string]$Root, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Manifest)
    $sep = [System.IO.Path]::DirectorySeparatorChar
    foreach ($e in $Manifest) {
        $p = [string]$e.Path
        if ([System.IO.Path]::IsPathRooted($p) -or ($p -split '[\\/]') -contains '..' -or $p -eq '') { throw "Ungültiger Pfad im Prüfsummen-Manifest: '$p'" }
    }
    $actual = @{}
    foreach ($a in (New-KitHashManifest -Root $Root)) { $actual[$a.Path] = $a.Sha256 }
    $problems = New-Object System.Collections.Generic.List[string]
    $listed = @{}
    foreach ($e in $Manifest) {
        $listed[[string]$e.Path] = $true
        if (-not $actual.ContainsKey([string]$e.Path)) { $problems.Add("fehlt: $($e.Path)") }
        elseif ($actual[[string]$e.Path] -ne [string]$e.Sha256) { $problems.Add("verändert: $($e.Path)") }
    }
    foreach ($k in $actual.Keys) { if (-not $listed.ContainsKey($k)) { $problems.Add("nicht im Manifest: $k") } }
    return $problems.ToArray()
}

function Save-LastGoodKit {
    <# Sichert watcher\ und webapp\ des Kits als letzten geprüften Stand samt Prüfsummen im geschützten Installer-Verzeichnis. #>
    Initialize-DeployDirectory -Path $script:DeployRoot
    $target = Join-Path $script:DeployRoot 'last-good'
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    foreach ($d in 'watcher', 'webapp') {
        $src = Join-Path $script:KitRoot $d
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $target -Recurse -Force }
    }
    $manifest = New-KitHashManifest -Root $target
    ConvertTo-Json -InputObject @($manifest) -Depth 3 | Set-Content -LiteralPath (Join-Path $script:DeployRoot 'last-good.sha256.json') -Encoding UTF8
}

function Restore-LastGoodKit {
    <#
        Setzt watcher\ und webapp\ des Kits auf den letzten geprüften Stand. Vorher werden Installer-Verzeichnis
        (Besitzer, DACL, kein Link) und jede Datei gegen die gespeicherten Prüfsummen geprüft; kopiert werden nur die im
        Manifest aufgeführten Dateien. $false, wenn es keinen Stand gibt.
    #>
    $source = Join-Path $script:DeployRoot 'last-good'
    $hashFile = Join-Path $script:DeployRoot 'last-good.sha256.json'
    if (-not (Test-Path -LiteralPath $source) -or -not (Test-Path -LiteralPath $hashFile)) { return $false }
    Initialize-DeployDirectory -Path $script:DeployRoot
    $manifest = @(Get-Content -LiteralPath $hashFile -Raw | ConvertFrom-Json)
    $problems = @(Test-KitHashManifest -Root $source -Manifest $manifest)
    if ($problems.Count -gt 0) { throw "Letzter geprüfter Stand ist verändert, Wiederherstellung abgelehnt: $($problems -join '; ')" }
    foreach ($d in 'watcher', 'webapp') {
        $to = Join-Path $script:KitRoot $d
        if (Test-Path -LiteralPath $to) { Remove-Item -LiteralPath $to -Recurse -Force }
    }
    foreach ($e in $manifest) {
        $to = Join-Path $script:KitRoot ([string]$e.Path)
        $dir = Split-Path -Parent $to
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Copy-Item -LiteralPath (Join-Path $source ([string]$e.Path)) -Destination $to -Force
        if ((Get-FileHash -LiteralPath $to -Algorithm SHA256).Hash -ne [string]$e.Sha256) { throw "Prüfsumme nach dem Kopieren abweichend: $($e.Path)" }
    }
    return $true
}

function Invoke-Install {
    param($Manifest, $Roles, $Domain)
    $changes = New-Object System.Collections.Generic.List[string]
    $cs = Get-ConnectionStrings -Manifest $Manifest
    Write-Step 'AD (gMSA, SPN, Benutzerrechte)'
    Invoke-AdStep -Manifest $Manifest -Roles $Roles -Domain $Domain -Changes $changes
    if ($Roles.WebApp) {
        Write-Step 'Datenbank'
        Invoke-DatabaseStep -Manifest $Manifest -Domain $Domain -Cs $cs -Changes $changes
    }
    if ($Roles.FileServer) {
        Write-Step 'Dateiserver und Watcher'
        Invoke-FileServerStep -Manifest $Manifest -Fs $Roles.FileServer -Domain $Domain -Cs $cs -Changes $changes
    }
    if ($Roles.WebApp) {
        Write-Step 'Web-App (IIS)'
        Invoke-WebAppStep -Manifest $Manifest -Domain $Domain -Cs $cs -Changes $changes
    }
    return , $changes
}

# Beim Dot-Sourcing (Pester) nur die Funktionen laden
if ($MyInvocation.InvocationName -eq '.') { return }

$exitCode = 0
try {
    $ErrorActionPreference = 'Stop'
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'install-all.ps1 muss als Administrator laufen.' }
    if (-not $ManifestPath) { throw 'Parameter -ManifestPath fehlt.' }
    $manifest = Read-DeploymentManifest -Path $ManifestPath
    $roles = Get-HostRoles -Manifest $manifest -ComputerName $env:COMPUTERNAME
    $domain = Get-DomainContext
    Write-Info "Umgebung $($manifest.Name) ($($manifest.Environment)), Host $env:COMPUTERNAME, Rollen: $(@(if ($roles.WebApp) { 'Web-App' }; if ($roles.FileServer) { 'Dateiserver' }) -join ', '), Konto $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"

    if ($Uninstall) {
        if ($roles.WebApp) {
            Import-Module WebAdministration -ErrorAction Stop
            Write-Step 'Web-App entfernen'
            Remove-WebAppInstallation -SiteName $manifest.WebApp.SiteName -AppPool $manifest.WebApp.AppPoolName -InstallPath $manifest.WebApp.InstallPath `
                -SecretsDirectory (Join-Path $script:WebDataRoot 'secrets') -PurgeData:$PurgeData
            $acct = Get-GmsaLogonName -NetBiosDomain $domain.NetBios -Name $manifest.Accounts.WebAppGmsa
            [void](Remove-ServicePrincipalName -Spn "HTTP/$($manifest.WebApp.HostName)" -Account $acct)
        }
        if ($roles.FileServer) {
            Write-Step 'Watcher entfernen'
            $u = @{ Uninstall = $true }
            if ($PurgeData) { $u.PurgeData = $true; $u.ServiceAccount = Get-GmsaLogonName -NetBiosDomain $domain.NetBios -Name $roles.FileServer.WatcherGmsa }
            $global:LASTEXITCODE = 0
            & (Join-Path $script:KitRoot 'install-service.ps1') @u
            if ($LASTEXITCODE -ne 0) { throw "install-service.ps1 -Uninstall ist mit Exitcode $LASTEXITCODE fehlgeschlagen." }
        }
        if (Test-DomainControllerHost) {
            Initialize-DeployDirectory -Path $script:DeployRoot
            $backup = Join-Path $script:DeployRoot 'policy-backup'
            if ($roles.FileServer) {
                $sid = Get-AccountSid -Account (Get-GmsaLogonName -NetBiosDomain $domain.NetBios -Name $roles.FileServer.WatcherGmsa)
                [void](Set-DcPolicyUserRights -DnsDomain $domain.DnsDomain -Sid $sid -Rights @('SeServiceLogonRight', 'SeSecurityPrivilege') -Present $false -BackupDirectory $backup)
            }
            if ($roles.WebApp) {
                $sid = Get-AccountSid -Account (Get-GmsaLogonName -NetBiosDomain $domain.NetBios -Name $manifest.Accounts.WebAppGmsa)
                [void](Set-DcPolicyUserRights -DnsDomain $domain.DnsDomain -Sid $sid -Rights @('SeBatchLogonRight') -Present $false -BackupDirectory $backup)
            }
        }
        Write-Info 'Deinstallation abgeschlossen. Datenbank, Ledger, gMSAs und SACL bleiben erhalten.'
    }
    else {
        if ($Rollback) {
            if (-not (Restore-LastGoodKit)) { throw 'Kein letzter geprüfter Stand vorhanden.' }
            Write-Info 'Programmdateien des letzten geprüften Stands eingesetzt.'
        }
        $changes = Invoke-Install -Manifest $manifest -Roles $roles -Domain $domain
        Write-Step 'Ergebnis'
        if ($changes.Count -eq 0) { Write-Info 'Keine Änderung (System entspricht dem Manifest).' }
        else { foreach ($c in $changes) { Write-Info "geändert: $c" } }
        if (-not $SkipSmokeTest) {
            Write-Step 'Rauchprüfung'
            $failures = Invoke-SmokeCheck -Manifest $manifest -Roles $roles -Cs (Get-ConnectionStrings -Manifest $manifest)
            if ($failures.Count -gt 0) {
                foreach ($f in $failures) { Write-Host "[install-all] FEHLER: $f" -ForegroundColor Red }
                if (-not $Rollback -and $changes.Count -gt 0 -and (Restore-LastGoodKit)) {
                    Write-Info 'Rauchprüfung fehlgeschlagen: letzter geprüfter Stand wird wieder eingespielt.'
                    [void](Invoke-Install -Manifest $manifest -Roles $roles -Domain $domain)
                }
                throw 'Rauchprüfung fehlgeschlagen.'
            }
            Save-LastGoodKit
            Write-Info 'Rauchprüfung bestanden.'
        }
    }
}
catch {
    Write-Host "[install-all] FEHLER: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 1
}
exit $exitCode
