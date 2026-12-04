# Web-App-Schritte von install-all.ps1: HTTPS-Zertifikat, Programmdateien, web.config, App-Pool unter gMSA,
# IIS-Site mit SNI-Bindung, Windows-Authentifizierung (Kerberos über den App-Pool-SPN), Secret-Store, Firewall.
# Wird von install-all.ps1 per Dot-Sourcing geladen; die Pester-Tests prüfen die reinen Funktionen.

#Requires -Version 5.1
Set-StrictMode -Version Latest

$script:ServerAuthOid = '1.3.6.1.5.5.7.3.1'
$script:WebSecretEntropyPrefix = 'SmbFileAuditMonitor.Secret:'

function Select-HttpsCertificate {
    <# Wählt aus den Zertifikaten das am längsten gültige mit Schlüssel, Serverauthentifizierung und dem Hostnamen (mind. 30 Tage gültig). #>
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Certificates,
        [Parameter(Mandatory = $true)][string]$HostName,
        [datetime]$Now = (Get-Date)
    )
    $candidates = @($Certificates | Where-Object {
            $_.HasPrivateKey -and $_.NotBefore -le $Now -and $_.NotAfter -gt $Now.AddDays(30) -and
            (@($_.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId }) -contains $script:ServerAuthOid) -and
            (@($_.DnsNameList | ForEach-Object { [string]$_.Unicode }) | Where-Object { $_ -ieq $HostName })
        })
    if ($candidates.Count -eq 0) { return $null }
    return ($candidates | Sort-Object NotAfter -Descending | Select-Object -First 1)
}

function Get-HttpsCertificate {
    <#
        Liefert ein gültiges Zertifikat für den Hostnamen aus LocalMachine\My (Kette geprüft). Fehlt eines, wird es bei
        der Unternehmens-CA mit der Vorlage aus dem Manifest beantragt. Nie selbstsigniert.
    #>
    param([Parameter(Mandatory = $true)][string]$HostName, [string]$Template)
    $valid = @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { Test-Certificate -Cert $_ -Policy SSL -DNSName $HostName -ErrorAction SilentlyContinue -WarningAction SilentlyContinue })
    $cert = Select-HttpsCertificate -Certificates $valid -HostName $HostName
    if ($cert) { return [pscustomobject]@{ Certificate = $cert; Changed = $false } }
    if ([string]::IsNullOrWhiteSpace($Template)) {
        throw "Kein gültiges HTTPS-Zertifikat für $HostName in LocalMachine\My und keine Zertifikatvorlage im Manifest (WebApp.CertificateTemplate)."
    }
    $res = Get-Certificate -Template $Template -DnsName $HostName -SubjectName "CN=$HostName" -CertStoreLocation Cert:\LocalMachine\My
    if ($res.Status -ne 'Issued') { throw "Zertifikatsantrag für $HostName nicht ausgestellt (Status $($res.Status))." }
    return [pscustomobject]@{ Certificate = $res.Certificate; Changed = $true }
}

function Set-WebConfigEnvironment {
    <# Setzt die Umgebungsvariablen des aspNetCore-Elements vollständig (sortiert) und erzwingt hostingModel inprocess. #>
    param([Parameter(Mandatory = $true)][string]$Xml, [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Variables)
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $false
    $doc.LoadXml($Xml)
    $node = $doc.SelectSingleNode('//aspNetCore')
    if (-not $node) { throw 'web.config enthält kein aspNetCore-Element.' }
    $node.SetAttribute('hostingModel', 'inprocess')
    $env = $node.SelectSingleNode('environmentVariables')
    if ($env) { [void]$node.RemoveChild($env) }
    $env = $doc.CreateElement('environmentVariables')
    foreach ($k in ($Variables.Keys | Sort-Object)) {
        $e = $doc.CreateElement('environmentVariable')
        $e.SetAttribute('name', [string]$k)
        $e.SetAttribute('value', [string]$Variables[$k])
        [void]$env.AppendChild($e)
    }
    [void]$node.AppendChild($env)
    return $doc
}

function Get-WebAppEnvironmentVariables {
    <# Umgebungswerte der Web-App; die AD-Werte kommen zur Laufzeit aus der Domäne, nicht aus dem Code. #>
    param(
        [Parameter(Mandatory = $true)][string]$Environment,
        [Parameter(Mandatory = $true)][string]$ConnectionString,
        [Parameter(Mandatory = $true)][string]$DnsDomain,
        [Parameter(Mandatory = $true)][string]$DomainDn,
        [Parameter(Mandatory = $true)][string]$DigestStorageTarget,
        [Parameter(Mandatory = $true)][string]$SecretsDirectory,
        [AllowEmptyString()][string]$LogDirectory,
        # Öffentliche Adresse; die Web-App leitet daraus AllowedHosts ab (sonst antwortet sie nur auf localhost)
        [Parameter(Mandatory = $true)][string]$PublicUrl
    )
    $v = [ordered]@{
        ASPNETCORE_ENVIRONMENT              = $Environment
        WatcherSettings__WebAppNotifyUrl    = $PublicUrl
        Telemetry__AllowAnonymousMetrics    = 'false'
        # Ereignisprotokoll nur ab Warnung (sonst landet jede SQL-Abfrage im Application-Log)
        Logging__EventLog__LogLevel__Default = 'Warning'
        ConnectionStrings__FileAudit        = $ConnectionString
        Auth__Ldap__Server                  = $DnsDomain
        Auth__Ldap__BaseDn                  = $DomainDn
        Auth__Ldap__UpnSuffix               = $DnsDomain
        LedgerSettings__DigestStorageTarget = $DigestStorageTarget
        Secrets__Directory                  = $SecretsDirectory
    }
    if (-not [string]::IsNullOrWhiteSpace($LogDirectory)) { $v['Paths__LogDirectory'] = $LogDirectory }
    return $v
}

function Get-WebSecretFileName {
    param([Parameter(Mandatory = $true)][string]$Name)
    if ($Name.Length -gt 64 -or $Name -cnotmatch '^[A-Za-z0-9_-][A-Za-z0-9._-]*$') { throw "Ungültiger Secret-Name '$Name'." }
    return $Name.ToLowerInvariant() + '.secret'
}

function ConvertTo-WebSecretPayload {
    <# Header wie SecretBlobHeader: "SFSB", Version 1, Bereich 1 (die Web-App liest mit Standardbereich). #>
    param([Parameter(Mandatory = $true)][byte[]]$Secret)
    $payload = New-Object byte[] (6 + $Secret.Length)
    $payload[0] = 0x53; $payload[1] = 0x46; $payload[2] = 0x53; $payload[3] = 0x42; $payload[4] = 1; $payload[5] = 1
    [Array]::Copy($Secret, 0, $payload, 6, $Secret.Length)
    return , $payload
}

function ConvertTo-ComparableSddl {
    <# SDDL von Besitzer und DACL ohne das Kennzeichen AI (automatisch vererbt), das Windows beim Speichern ergänzt. #>
    param([Parameter(Mandatory = $true)]$Security)
    return ($Security.GetSecurityDescriptorSddlForm('Access, Owner') -replace 'D:PAI', 'D:P' -replace 'D:AI', 'D:')
}

function New-ProtectedDirectory {
    <# Verzeichnis mit geschützter DACL: Vollzugriff SYSTEM und Administratoren, optional Lese-/Schreibrechte weiterer SIDs. Liefert $true bei Änderung. #>
    param([Parameter(Mandatory = $true)][string]$Path, [hashtable]$Grants = @{})
    $changed = $false
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null; $changed = $true }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "$Path ist ein Link; abgebrochen." }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if (@('S-1-5-18', 'S-1-5-32-544') -notcontains $owner) { throw "$Path gehört $owner (nicht SYSTEM/Administratoren); möglicherweise vorab angelegt. Prüfen und entfernen." }
    $want = New-Object System.Security.AccessControl.DirectorySecurity
    $want.SetAccessRuleProtection($true, $false)
    $want.SetOwner((New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $want.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', $inherit, 'None', 'Allow')))
    }
    foreach ($sid in $Grants.Keys) {
        $want.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), [System.Security.AccessControl.FileSystemRights]$Grants[$sid], $inherit, 'None', 'Allow')))
    }
    $current = Get-Acl -LiteralPath $Path
    if ((ConvertTo-ComparableSddl $current) -ne (ConvertTo-ComparableSddl $want)) {
        Set-Acl -LiteralPath $Path -AclObject $want
        $changed = $true
    }
    return $changed
}

function Set-WebSecretIfMissing {
    <# Schreibt ein zufälliges Geheimnis (DPAPI LocalMachine, Format FileSecretStore), falls es fehlt. Wert erscheint nie in einer Ausgabe. #>
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][string]$Name, [int]$Bytes = 64)
    $file = Join-Path $Directory (Get-WebSecretFileName -Name $Name)
    if (Test-Path -LiteralPath $file) { return $false }
    Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
    $secret = New-Object byte[] $Bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($secret)
        $payload = ConvertTo-WebSecretPayload -Secret $secret
        $entropy = [System.Text.Encoding]::UTF8.GetBytes($script:WebSecretEntropyPrefix + $Name.ToLowerInvariant())
        $blob = [System.Security.Cryptography.ProtectedData]::Protect($payload, $entropy, [System.Security.Cryptography.DataProtectionScope]::LocalMachine)
        [Array]::Clear($payload, 0, $payload.Length)
        $fs = New-Object System.IO.FileStream($file, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { $fs.Write($blob, 0, $blob.Length) } finally { $fs.Dispose() }
    }
    finally { [Array]::Clear($secret, 0, $secret.Length); $rng.Dispose() }
    return $true
}

function Get-FileHashMap {
    param([Parameter(Mandatory = $true)][string]$Root)
    $map = @{}
    if (-not (Test-Path -LiteralPath $Root)) { return $map }
    $base = (Resolve-Path -LiteralPath $Root).ProviderPath.TrimEnd('\') + '\'
    foreach ($f in (Get-ChildItem -LiteralPath $Root -Recurse -File)) {
        $map[$f.FullName.Substring($base.Length)] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    }
    return $map
}

function Sync-WebAppFiles {
    <#
        Gleicht die Programmdateien ab (SHA-256). Bei Abweichung: app_offline.htm, Sicherung des bisherigen Stands nach
        -BackupPath (für -Rollback), Kopieren, überzählige Dateien löschen (außer logs\). web.config wird gesondert erzeugt.
        Liefert $true bei Änderung.
    #>
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Target, [Parameter(Mandatory = $true)][string]$BackupPath)
    $src = Get-FileHashMap -Root $Source
    $dst = Get-FileHashMap -Root $Target
    $diff = @($src.Keys | Where-Object { $_ -ne 'web.config' -and $dst[$_] -ne $src[$_] }) +
        @($dst.Keys | Where-Object { $_ -ne 'web.config' -and $_ -ne 'app_offline.htm' -and -not $src.ContainsKey($_) -and $_ -notlike 'logs\*' })
    if ($diff.Count -eq 0) { return $false }
    if (-not (Test-Path -LiteralPath $Target)) { New-Item -ItemType Directory -Path $Target -Force | Out-Null }
    $offline = Join-Path $Target 'app_offline.htm'
    Set-Content -LiteralPath $offline -Value '<html><body>Aktualisierung läuft.</body></html>' -Encoding UTF8
    Start-Sleep -Seconds 3
    if ($dst.Count -gt 0) {
        if (Test-Path -LiteralPath $BackupPath) { Remove-Item -LiteralPath $BackupPath -Recurse -Force }
        New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null
        Get-ChildItem -LiteralPath $Target -Force | Where-Object { $_.Name -ne 'app_offline.htm' -and $_.Name -ne 'logs' } |
            Copy-Item -Destination $BackupPath -Recurse -Force
    }
    foreach ($rel in $src.Keys) {
        if ($rel -eq 'web.config') { continue }
        if ($dst[$rel] -eq $src[$rel]) { continue }
        $to = Join-Path $Target $rel
        $dir = Split-Path $to -Parent
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Copy-Item -LiteralPath (Join-Path $Source $rel) -Destination $to -Force
    }
    foreach ($rel in $dst.Keys) {
        if ($rel -eq 'web.config' -or $rel -eq 'app_offline.htm' -or $rel -like 'logs\*' -or $src.ContainsKey($rel)) { continue }
        Remove-Item -LiteralPath (Join-Path $Target $rel) -Force
    }
    return $true
}

function Write-WebConfig {
    <# Erzeugt web.config aus der veröffentlichten Vorlage mit den Umgebungsvariablen; $true bei Änderung. #>
    param([Parameter(Mandatory = $true)][string]$TemplatePath, [Parameter(Mandatory = $true)][string]$Target, [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Variables)
    $doc = Set-WebConfigEnvironment -Xml ([System.IO.File]::ReadAllText($TemplatePath)) -Variables $Variables
    # UTF-8 ohne BOM; die XML-Deklaration muss zur Kodierung passen (IIS lehnt utf-16 in einer UTF-8-Datei ab)
    $ms = New-Object System.IO.MemoryStream
    $settings = New-Object System.Xml.XmlWriterSettings
    $settings.Indent = $true
    $settings.OmitXmlDeclaration = $false
    $settings.Encoding = New-Object System.Text.UTF8Encoding $false
    $xw = [System.Xml.XmlWriter]::Create($ms, $settings)
    $doc.Save($xw); $xw.Dispose()
    $text = (New-Object System.Text.UTF8Encoding $false).GetString($ms.ToArray())
    $ms.Dispose()
    $path = Join-Path $Target 'web.config'
    if ((Test-Path -LiteralPath $path) -and ([System.IO.File]::ReadAllText($path) -eq $text)) { return $false }
    [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding $false))
    return $true
}

function Set-ConfigValue {
    <# Setzt eine IIS-Konfigurationseigenschaft nur bei Abweichung; $true bei Änderung. #>
    param([string]$PSPath = 'MACHINE/WEBROOT/APPHOST', [string]$Location, [Parameter(Mandatory = $true)][string]$Filter, [Parameter(Mandatory = $true)][string]$Name, $Value)
    $args1 = @{ PSPath = $PSPath; Filter = $Filter; Name = $Name }
    if ($Location) { $args1.Location = $Location }
    $current = Get-WebConfigurationProperty @args1
    if ($null -ne $current -and $current.PSObject.Properties['Value']) { $current = $current.Value }
    if ([string]$current -eq [string]$Value) { return $false }
    Set-WebConfigurationProperty @args1 -Value $Value
    return $true
}

function Set-WebAppPool {
    <# App-Pool ohne verwaltete Laufzeit, Identität gMSA (ohne Kennwort), immer laufend, Benutzerprofil geladen. #>
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Identity)
    $changed = $false
    if (-not (Test-Path "IIS:\AppPools\$Name")) { New-WebAppPool -Name $Name | Out-Null; $changed = $true }
    $f = "system.applicationHost/applicationPools/add[@name='$Name']"
    $wanted = [ordered]@{
        managedRuntimeVersion        = ''
        startMode                    = 'AlwaysRunning'
        'processModel.identityType'  = 'SpecificUser'
        'processModel.userName'      = $Identity
        'processModel.loadUserProfile' = 'True'
        'processModel.idleTimeout'   = '00:00:00'
        'recycling.periodicRestart.time' = '00:00:00'
    }
    foreach ($k in $wanted.Keys) {
        $parts = $k.Split('.')
        $filter = if ($parts.Count -gt 1) { $f + '/' + (($parts[0..($parts.Count - 2)]) -join '/') } else { $f }
        if (Set-ConfigValue -Filter $filter -Name $parts[-1] -Value $wanted[$k]) { $changed = $true }
    }
    # gMSA: leeres Kennwort (IIS holt es aus dem AD)
    $pw = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "$f/processModel" -Name password
    if ($null -ne $pw -and $pw.PSObject.Properties['Value']) { $pw = $pw.Value }
    if (-not [string]::IsNullOrEmpty([string]$pw)) {
        Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter "$f/processModel" -Name password -Value ''
        $changed = $true
    }
    return $changed
}

function Set-WebAppSite {
    <# Site mit HTTPS-Bindung (SNI, Hostname) und Zertifikat; keine HTTP-Bindung. $true bei Änderung. #>
    param(
        [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$PhysicalPath,
        [Parameter(Mandatory = $true)][string]$AppPool, [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][int]$Port, [Parameter(Mandatory = $true)][string]$Thumbprint
    )
    $changed = $false
    $site = Get-Website -Name $Name -ErrorAction SilentlyContinue
    if (-not $site) {
        New-Website -Name $Name -PhysicalPath $PhysicalPath -ApplicationPool $AppPool -HostHeader $HostName -Port $Port -Ssl -SslFlags 1 | Out-Null
        $changed = $true
    }
    $sf = "system.applicationHost/sites/site[@name='$Name']"
    if (Set-ConfigValue -Filter "$sf/application[@path='/']/virtualDirectory[@path='/']" -Name physicalPath -Value $PhysicalPath) { $changed = $true }
    if (Set-ConfigValue -Filter "$sf/application[@path='/']" -Name applicationPool -Value $AppPool) { $changed = $true }
    $info = "*:${Port}:$HostName"
    foreach ($b in @(Get-WebBinding -Name $Name)) {
        if ($b.protocol -ne 'https' -or $b.bindingInformation -ne $info) {
            Remove-WebBinding -Name $Name -BindingInformation $b.bindingInformation -Protocol $b.protocol
            $changed = $true
        }
    }
    $binding = Get-WebBinding -Name $Name -Protocol https -HostHeader $HostName -Port $Port
    if (-not $binding) {
        New-WebBinding -Name $Name -Protocol https -HostHeader $HostName -Port $Port -SslFlags 1
        $binding = Get-WebBinding -Name $Name -Protocol https -HostHeader $HostName -Port $Port
        $changed = $true
    }
    if ([int]$binding.sslFlags -ne 1) { Set-ConfigValue -Filter "$sf/bindings/binding[@bindingInformation='$info']" -Name sslFlags -Value 1 | Out-Null; $changed = $true }
    if ([string]$binding.certificateHash -ne $Thumbprint) {
        $binding.AddSslCertificate($Thumbprint, 'My')
        $changed = $true
    }
    # Authentifizierung: anonym (Health, JWT-API) und Windows (Negotiate; Kerberos über den SPN am App-Pool-Konto)
    $auth = 'system.webServer/security/authentication'
    if (Set-ConfigValue -Location $Name -Filter "$auth/anonymousAuthentication" -Name enabled -Value 'True') { $changed = $true }
    if (Set-ConfigValue -Location $Name -Filter "$auth/windowsAuthentication" -Name enabled -Value 'True') { $changed = $true }
    if (Set-ConfigValue -Location $Name -Filter "$auth/windowsAuthentication" -Name useKernelMode -Value 'True') { $changed = $true }
    if (Set-ConfigValue -Location $Name -Filter "$auth/windowsAuthentication" -Name useAppPoolCredentials -Value 'True') { $changed = $true }
    if ($changed -or (Get-Website -Name $Name).State -ne 'Started') { Start-Website -Name $Name -ErrorAction SilentlyContinue }
    return $changed
}

function Set-HttpsFirewallRule {
    <# Eingehend TCP <Port> für die Web-App (Domänenprofil). $true bei Änderung. #>
    param([Parameter(Mandatory = $true)][int]$Port, [string]$Name = 'SmbFileAuditMonitor-WebApp-HTTPS')
    $rule = Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
    if ($rule) {
        $pf = $rule | Get-NetFirewallPortFilter
        if ([string]$pf.LocalPort -eq [string]$Port -and $rule.Enabled -eq 'True' -and $rule.Action -eq 'Allow') { return $false }
        Remove-NetFirewallRule -Name $Name
    }
    New-NetFirewallRule -Name $Name -DisplayName 'SmbFileAuditMonitor Web-App (HTTPS)' -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Domain | Out-Null
    return $true
}

function Get-DigestTargetShare {
    <# Zerlegt das Digest-Ziel (\\host\freigabe) und prüft, ob die Freigabe auf diesem Host liegt. #>
    param([Parameter(Mandatory = $true)][string]$Target, [Parameter(Mandatory = $true)][string]$ComputerName, [Parameter(Mandatory = $true)][string]$DnsDomain)
    if ($Target -notmatch '^\\\\([^\\]+)\\([^\\]+)\\?$') { throw "LedgerSettings:DigestStorageTarget '$Target' muss eine Freigabe der Form \\host\freigabe sein." }
    $h = $Matches[1]; $share = $Matches[2]
    $local = ($h -ieq $ComputerName) -or ($h -ieq "$ComputerName.$DnsDomain")
    return [pscustomobject]@{ Host = $h; ShareName = $share; Local = $local }
}

function Set-DigestTargetAccess {
    <#
        Write-once-Rechte des Web-App-gMSA auf der Digest-Ablage (nur wenn sie auf diesem Host liegt): am Ordner Dateien
        anlegen und lesen, an Dateien nur lesen (OWNER RIGHTS der Ablage verhindert Ändern durch den Ersteller), Freigabe
        Ändern. Liefert die Liste der Änderungen. Liegt die Ablage auf einem anderen Host, richtet dessen Administrator
        die gleichen Rechte ein (Hinweis in der Ausgabe).
    #>
    param([Parameter(Mandatory = $true)][string]$Target, [Parameter(Mandatory = $true)][string]$Account, [Parameter(Mandatory = $true)][string]$Sid, [Parameter(Mandatory = $true)][string]$DnsDomain)
    $changes = New-Object System.Collections.Generic.List[string]
    $t = Get-DigestTargetShare -Target $Target -ComputerName $env:COMPUTERNAME -DnsDomain $DnsDomain
    if (-not $t.Local) { return , @("Digest-Ablage $Target liegt auf einem anderen Host: Rechte für $Account dort einrichten") }
    $share = Get-SmbShare -Name $t.ShareName -ErrorAction SilentlyContinue
    if (-not $share) { throw "Freigabe $($t.ShareName) der Digest-Ablage fehlt auf diesem Host." }
    $id = New-Object System.Security.Principal.SecurityIdentifier $Sid
    $acl = Get-Acl -LiteralPath $share.Path
    $mine = @($acl.Access | Where-Object { -not $_.IsInherited -and $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $Sid })
    $folderRights = [System.Security.AccessControl.FileSystemRights]'CreateFiles, Read, Synchronize'
    $fileRights = [System.Security.AccessControl.FileSystemRights]'Read, Synchronize'
    $hasFolder = @($mine | Where-Object { $_.InheritanceFlags -eq 'None' -and $_.FileSystemRights -eq $folderRights -and $_.AccessControlType -eq 'Allow' }).Count -eq 1
    $hasFiles = @($mine | Where-Object { $_.InheritanceFlags -eq 'ObjectInherit' -and $_.PropagationFlags -eq 'InheritOnly' -and $_.FileSystemRights -eq $fileRights -and $_.AccessControlType -eq 'Allow' }).Count -eq 1
    if (-not ($hasFolder -and $hasFiles -and $mine.Count -eq 2)) {
        foreach ($r in $mine) { [void]$acl.RemoveAccessRuleSpecific($r) }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, $folderRights, 'None', 'None', 'Allow')))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, $fileRights, 'ObjectInherit', 'InheritOnly', 'Allow')))
        Set-Acl -LiteralPath $share.Path -AclObject $acl
        $changes.Add("Write-once-Rechte für $Account auf $($share.Path)")
    }
    $sa = @(Get-SmbShareAccess -Name $t.ShareName | Where-Object { $_.AccountName -ieq $Account -and $_.AccessControlType -eq 'Allow' })
    if (@($sa | Where-Object { [string]$_.AccessRight -eq 'Change' }).Count -eq 0) {
        Grant-SmbShareAccess -Name $t.ShareName -AccountName $Account -AccessRight Change -Force | Out-Null
        $changes.Add("Freigabe $($t.ShareName): Ändern für $Account")
    }
    return , $changes.ToArray()
}

function Remove-WebAppInstallation {
    <# Deinstallation: Site, App-Pool, Firewall-Regel, Programmdateien; Secrets nur mit -PurgeData. #>
    param([string]$SiteName, [string]$AppPool, [string]$InstallPath, [string]$SecretsDirectory, [switch]$PurgeData)
    if (Get-Website -Name $SiteName -ErrorAction SilentlyContinue) { Remove-Website -Name $SiteName }
    if (Test-Path "IIS:\AppPools\$AppPool") { Remove-WebAppPool -Name $AppPool }
    Remove-NetFirewallRule -Name 'SmbFileAuditMonitor-WebApp-HTTPS' -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $InstallPath) { Remove-Item -LiteralPath $InstallPath -Recurse -Force }
    if ($PurgeData -and (Test-Path -LiteralPath $SecretsDirectory)) { Remove-Item -LiteralPath $SecretsDirectory -Recurse -Force }
}
