<#
.SYNOPSIS
    Installiert, aktualisiert oder entfernt den Watcher-Dienst SmbFileAuditMonitor auf einem Dateiserver.

.DESCRIPTION
    Richtet den Watcher-Dienst gemäß src/windows/SmbFileAuditMonitor.WatcherService/INSTALLATION.md ein. Jeder Schritt prüft
    zuerst den Ist-Zustand und ändert nur Abweichungen; ein wiederholter Lauf ändert nichts. -WhatIf zeigt die
    Änderungen, ohne sie auszuführen.

    Schritte:
      - LongPathsEnabled = 1; Stopp-Frist beim Herunterfahren (WaitToKillServiceTimeout) mindestens
        ShutdownDeadlineSeconds + 15 s (wird nur angehoben).
      - %ProgramData%\SmbFileAuditMonitor mit secrets, Daten- und Protokollverzeichnis: restriktive ACL (Vollzugriff nur
        SYSTEM, Administratoren, Dienstkonto; Vererbung aus; Besitzer Administratoren). Zu offene ACLs werden korrigiert.
        Ist ein Glied der Kette ab %ProgramData% ein Reparse-Point (Symlink/Junction), gehört ein vorhandenes
        Verzeichnis nicht SYSTEM bzw. Administratoren oder gibt es anderen Konten Schreib- oder Anlegerechte, bricht das
        Skript vor jeder Änderung ab. Ein vorhandener Inhalt wird vor dem Schreiben von Geheimnissen auf Links, harte
        Links und fremde Besitzer durchsucht. Löschen (-PurgeData, Programmdateien) folgt keinem Link und sperrt jedes
        Verzeichnis vor dem Aufzählen auf SYSTEM und Administratoren.
      - Programmdateien aus -PublishPath nach -InstallPath abgleichen (SHA-256; ein laufender Dienst wird dafür
        gestoppt und danach wieder gestartet).
      - Dienst per sc.exe anlegen bzw. angleichen (Autostart, Wiederherstellung restart/5000 auch bei Fehler-Exitcode),
        Dienstkonto über Win32_Service.Change (Passwort nie in einer Befehlszeile), Dienst-Umgebung
        (DOTNET_ENVIRONMENT und optionale Konfigurationsschlüssel) im Registry-Wert Environment.
      - Dienstkonto (außer LocalSystem): Mitglied von Event Log Readers, Benutzerrechte Manage auditing and security
        log (SeSecurityPrivilege) und Als Dienst anmelden (SeServiceLogonRight).
      - Domänencontroller (Win32_ComputerSystem.DomainRole 4 oder 5): Es gibt keine lokale SAM; Event Log Readers
        (S-1-5-32-573) ist eine domänenlokale Gruppe unter CN=Builtin. Der Gruppenname wird per SID aufgelöst
        (sprachunabhängig) und die Mitgliedschaft nach vorheriger Prüfung über ADSI (WinNT://<Rechner>/<Gruppe>,group)
        gesetzt; sie wirkt domänenweit auf allen Domänencontrollern. Die Benutzerrechte SeSecurityPrivilege und
        SeServiceLogonRight legt auf Domänencontrollern die GPO Default Domain Controllers Policy fest; eine lokale
        Vergabe wird beim nächsten Richtlinienabgleich überschrieben. Das Skript liest deren GptTmpl.inf (SYSVOL) und
        warnt je Recht, das die GPO ohne das Dienstkonto festlegt (bei -Uninstall: noch mit ihm), sowie wenn die GPO
        nicht lesbar ist; die Abschlussmeldung nennt den Befund. Abhilfe: das Dienstkonto in dieser GPO unter
        Zuweisen von Benutzerrechten ergänzen bzw. entfernen.
      - Geheimnisse im DPAPI-Secret-Store %ProgramData%\SmbFileAuditMonitor\secrets.

    Verzeichnisse, Links und verbleibendes Zeitfenster:
      Vor jeder Änderung werden alle Verzeichnisse ab %ProgramData% geprüft (keine Reparse-Points, Besitzer SYSTEM oder
      Administratoren, keine Schreib- oder Anlegerechte für andere Konten als SYSTEM, Administratoren und das
      Dienstkonto) und ein vorhandener Inhalt durchsucht. ACLs werden nur über eine Handle-Kette gesetzt: Per Pfad wird
      nur die Laufwerkswurzel geöffnet, jede weitere Komponente einzeln relativ zum Eltern-Handle (NtCreateFile mit
      RootDirectory und FILE_OPEN_REPARSE_POINT; fehlende Verzeichnisse werden so direkt mit restriktiver DACL
      angelegt). Nach jedem Öffnen wird der Endpfad des Handles (GetFinalPathNameByHandle, ohne \\?\-Präfix, ohne
      Groß-/Kleinschreibung) mit dem erwarteten Pfad verglichen; jede Abweichung, jeder Reparse-Point und ein fremder
      Besitzer des Ziels (auf dem Handle geprüft) brechen vor jeder ACL-Änderung bzw. jedem Löschen ab. Die Handles
      der Kette werden ohne FILE_SHARE_DELETE gehalten, sodass kein Glied währenddessen umbenannt werden kann. Ein
      Junction in einer Zwischenkomponente wird damit nie verfolgt (FILE_FLAG_OPEN_REPARSE_POINT allein schützt nur die
      letzte Komponente).
      Reihenfolge: Ist eine Änderung nötig, werden zuerst alle Verzeichnisse ab %ProgramData%\SmbFileAuditMonitor von
      oben nach unten auf SYSTEM und Administratoren gesperrt (auch bereits korrekte Vorfahren), dann Kette und Inhalt
      erneut geprüft; das Dienstkonto erhält seine Rechte erst nach Abschluss aller Verzeichnisse.
      Beim Löschen gilt je Verzeichnis: prüfen (Besitzer, kein Link) -> sperren (nur SYSTEM/Administratoren, über die
      Handle-Kette) -> erneut prüfen -> aufzählen und löschen.
      Verbleibendes Zeitfenster: Die Laufwerkswurzel und %ProgramData% selbst werden per Pfad bzw. relativ geöffnet
      und nur über den Endpfad bestätigt. Vor dem Sperren kann das Dienstkonto in Verzeichnissen, in denen es bereits
      Vollzugriff hat, Einträge austauschen; das Sperren prüft den Besitzer auf dem Handle, die erneute Prüfung danach
      erkennt untergeschobene Links und Inhalte. Gelöscht wird nach dem Sperren weiterhin per Pfad; das ist sicher,
      weil zu diesem Zeitpunkt alle Vorfahren unterhalb von %ProgramData% (bzw. %ProgramFiles%) nur noch SYSTEM und
      Administratoren zugänglich sind. Hält ein anderer Prozess ein Verzeichnis der Kette mit Löschzugriff offen,
      bricht das Öffnen mit einer Freigabeverletzung ab (keine Änderung). Gegen Administratoren und SYSTEM schützt das
      Skript nicht.

    Geheimnisse und DPAPI CurrentUser – gewählter Mechanismus: einmalige geplante Aufgabe unter dem Dienstkonto.
      DPAPI CurrentUser bindet einen Blob an das Konto, das ihn erzeugt; der Administrator kann ihn nicht für das
      Dienstkonto erzeugen. Der Installer legt daher je Geheimnis eine Staging-Datei (<name>.staging, DPAPI LocalMachine
      mit eigener Entropie) im ACL-geschützten Secret-Verzeichnis ab und startet eine einmalige geplante Aufgabe unter
      dem Dienstkonto. Diese schützt jedes Geheimnis mit DPAPI CurrentUser im Format des FileSecretStore (Header
      SFSB, Version 1, Bereich CurrentUser; Entropie SmbFileAuditMonitor.Secret:<name>; Datei <name>.secret,
      atomar ersetzt) und löscht die Staging-Dateien. Die Aufgabe, das Import-Skript (enthält keine Geheimnisse) und
      übrig gebliebene Staging-Dateien entfernt der Installer in jedem Fall. Für gMSA und Dienstbenutzer erhält das
      Konto dafür vorübergehend Als Batchauftrag anmelden (SeBatchLogonRight), das danach wieder entzogen wird.
      Ein Helfermodus des Dienstes wurde verworfen, weil er Geheimnisse über eine zusätzliche Schnittstelle des
      Dienstes annehmen müsste; Start-Process -Credential funktioniert in Remote-Sitzungen (install-all.ps1) nicht.

    Geheimnisse werden nur als SecureString angenommen (Parameter, Pipeline-Objekt mit gleichnamigen Eigenschaften oder
    Eingabeaufforderung) und erscheinen nie in Ausgabe, Protokoll, Transkript oder Dateien außerhalb des Secret-Stores.
      - Privacy.SubjectKeyHmac, Privacy.EventKeyHmac: Base64, mindestens 32 Byte, auf allen Watchern gleich. Fehlen sie,
        wird nachgefragt. Vorhandene Schlüssel werden nur mit -ReplaceSecrets ersetzt.
      - Privacy.PendingIdentityKey: wird je Server zufällig erzeugt (32 Byte), nie ersetzt (außer bei Kontowechsel).
      - Sql.Password: nur bei Angabe von -SqlPassword (Lab mit SQL-Login).

    Unterstützte Dienstkonten: LocalSystem (Standard), gMSA (Name endet auf $) und Dienstbenutzer mit Passwort.
    Virtuelle Konten (NT SERVICE\…), LocalService und NetworkService werden abgelehnt.

    Das Skript enthält keine Domänen-, Host-, Freigabe- oder Domänen-SID-Werte; verwendet werden nur die bekannten,
    umgebungsunabhängigen SIDs von SYSTEM, Administratoren und Event Log Readers. Es läuft unter Windows
    PowerShell 5.1 und PowerShell 7 und ist eigenständig (Aufruf per Invoke-Command -FilePath aus install-all.ps1).

.PARAMETER ServiceName
    Dienstname (Standard SmbFileAuditMonitor). Position 0 wie in der Spec-Vorlage.

.PARAMETER PublishPath
    Ausgabe von dotnet publish des WatcherService (enthält SmbFileAuditMonitor.WatcherService.exe). Position 1.

.PARAMETER InstallPath
    Installationsverzeichnis; Standard %ProgramFiles%\SmbFileAuditMonitor\Watcher. Position 2.

.PARAMETER DisplayName
    Anzeigename des Servers (ServerIdentity:DisplayName); leer = Maschinenname. Position 3.

.PARAMETER Environment
    Wert von DOTNET_ENVIRONMENT (wählt appsettings.<Environment>.json). Position 4.

.PARAMETER ServiceAccount
    Dienstkonto: LocalSystem, gMSA (DOMÄNE\name$) oder Dienstbenutzer. Position 5. Mit -Uninstall -PurgeData nur
    nötig, wenn der Dienst schon entfernt ist: dann sind die Rechte dieses Kontos im Datenverzeichnis zulässig.

.PARAMETER ServiceAccountPassword
    Passwort eines Dienstbenutzers (SecureString); wird bei Bedarf abgefragt.

.PARAMETER ConnectionString
    Optional: ConnectionStrings:FileAudit als Dienst-Umgebungsvariable, ohne Passwort.

.PARAMETER DataDirectory
    Optional: Datenverzeichnis unterhalb von %ProgramData%\SmbFileAuditMonitor (Standard …\Watcher).

.PARAMETER LogDirectory
    Optional: Protokollverzeichnis unterhalb von %ProgramData%\SmbFileAuditMonitor (Standard <Datenverzeichnis>\logs).

.PARAMETER ShutdownDeadlineSeconds
    WatcherSettings:ShutdownDeadlineSeconds des Dienstes (Standard 25); bestimmt die Stopp-Frist.

.PARAMETER SubjectKeyHmac
    HMAC-Schlüssel des SubjectKey als SecureString (Base64).

.PARAMETER EventKeyHmac
    HMAC-Schlüssel des EventKey als SecureString (Base64).

.PARAMETER SqlPassword
    Optional: SQL-Passwort (nur Lab mit SQL-Login) als SecureString.

.PARAMETER ReplaceSecrets
    Vorhandene Geheimnisse (HMAC-Schlüssel, SQL-Passwort) ersetzen. Achtung: neue HMAC-Schlüssel ändern alle
    Pseudonyme; sie müssen auf allen Watchern gleich sein.

.PARAMETER StartService
    Dienst nach der Installation starten.

.PARAMETER Uninstall
    Dienst entfernen (Dienst, Programmdateien, Gruppenmitgliedschaft, Benutzerrechte). Daten, Protokolle und
    Geheimnisse bleiben erhalten.

.PARAMETER PurgeData
    Mit -Uninstall: auch %ProgramData%\SmbFileAuditMonitor (Spool, Protokolle, Geheimnisse) löschen.

.EXAMPLE
    $subject = Read-Host 'Privacy.SubjectKeyHmac' -AsSecureString
    $eventKey = Read-Host 'Privacy.EventKeyHmac' -AsSecureString
    .\install-service.ps1 -PublishPath C:\Deploy\watcher-publish -Environment Production `
        -ServiceAccount 'DOMÄNE\svc-watcher$' -SubjectKeyHmac $subject -EventKeyHmac $eventKey -StartService

    Erstinstallation mit gMSA.

.EXAMPLE
    .\install-service.ps1 -PublishPath C:\Deploy\watcher-publish -Environment Production -ServiceAccount 'DOMÄNE\svc-watcher$' -WhatIf

    Zeigt, was ein erneuter Lauf (z. B. nach einem Update) ändern würde.

.EXAMPLE
    [pscustomobject]@{ SubjectKeyHmac = $subject; EventKeyHmac = $eventKey; SqlPassword = $sql } |
        .\install-service.ps1 -PublishPath C:\Deploy\watcher-publish -Environment Development

    Geheimnisse über die Pipeline (Lab mit SQL-Login, Dienst unter LocalSystem).

.EXAMPLE
    .\install-service.ps1 -Uninstall -PurgeData

    Entfernt den Dienst einschließlich Daten und Geheimnissen.

.NOTES
    Nur unter Windows lauffähig (als Administrator). Die Pester-Tests unter src/windows/deploy/tests mocken alle
    Windows-Befehle und laufen unter pwsh auf macOS und in CI.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Install')]
param(
    [Parameter(Position = 0)][string]$ServiceName = 'SmbFileAuditMonitor',
    [Parameter(Position = 1, ParameterSetName = 'Install')][string]$PublishPath,
    [Parameter(Position = 2)][string]$InstallPath,
    [Parameter(Position = 3, ParameterSetName = 'Install')][string]$DisplayName,
    [Parameter(Position = 4, ParameterSetName = 'Install')][string]$Environment,
    [Parameter(Position = 5)][string]$ServiceAccount = 'LocalSystem',
    [Parameter(ParameterSetName = 'Install', ValueFromPipelineByPropertyName = $true)][System.Security.SecureString]$ServiceAccountPassword,
    [Parameter(ParameterSetName = 'Install')][string]$ConnectionString,
    [Parameter(ParameterSetName = 'Install')][string]$DataDirectory,
    [Parameter(ParameterSetName = 'Install')][string]$LogDirectory,
    [Parameter(ParameterSetName = 'Install')][ValidateRange(1, 3600)][int]$ShutdownDeadlineSeconds = 25,
    [Parameter(ParameterSetName = 'Install', ValueFromPipelineByPropertyName = $true)][System.Security.SecureString]$SubjectKeyHmac,
    [Parameter(ParameterSetName = 'Install', ValueFromPipelineByPropertyName = $true)][System.Security.SecureString]$EventKeyHmac,
    [Parameter(ParameterSetName = 'Install', ValueFromPipelineByPropertyName = $true)][System.Security.SecureString]$SqlPassword,
    [Parameter(ParameterSetName = 'Install')][switch]$ReplaceSecrets,
    [Parameter(ParameterSetName = 'Install')][switch]$StartService,
    [Parameter(Mandatory = $true, ParameterSetName = 'Uninstall')][switch]$Uninstall,
    [Parameter(ParameterSetName = 'Uninstall')][switch]$PurgeData
)

Set-StrictMode -Version Latest

# ============================================================================
# Dateiformat des DPAPI-Secret-Stores (entspricht FileSecretStore und SecretBlobHeader)
# ============================================================================

$script:SecretEntropyPrefix = 'SmbFileAuditMonitor.Secret:'

function Get-NormalizedSecretName {
    param([Parameter(Mandatory = $true)][string]$Name)
    if ($Name.Length -gt 64) { throw "Secret-Name länger als 64 Zeichen." }
    if ($Name -cnotmatch '^[A-Za-z0-9_-][A-Za-z0-9._-]*$') {
        throw "Secret-Name enthält unzulässige Zeichen (erlaubt: A–Z, a–z, 0–9, . _ -)."
    }
    return $Name.ToLowerInvariant()
}

function Get-SecretFileName {
    param([Parameter(Mandatory = $true)][string]$Name)
    return (Get-NormalizedSecretName -Name $Name) + '.secret'
}

function Get-SecretEntropy {
    param([Parameter(Mandatory = $true)][string]$Name)
    return [System.Text.Encoding]::UTF8.GetBytes($script:SecretEntropyPrefix + (Get-NormalizedSecretName -Name $Name))
}

function ConvertTo-SecretPayload {
    # Header im geschützten Payload: "SFSB", Version 1, Bereich 1 (CurrentUser)
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Secret)
    if ($Secret.Length -eq 0) { throw "Leere Geheimnisse werden nicht gespeichert." }
    $payload = New-Object byte[] (6 + $Secret.Length)
    $payload[0] = 0x53; $payload[1] = 0x46; $payload[2] = 0x53; $payload[3] = 0x42
    $payload[4] = 1
    $payload[5] = 1
    [Array]::Copy($Secret, 0, $payload, 6, $Secret.Length)
    return , $payload
}

function Get-SecureStringChars {
    # Liest die Zeichen einer SecureString in ein char[], ohne einen unveränderlichen String zu erzeugen
    param([Parameter(Mandatory = $true)][System.Security.SecureString]$Value)
    $chars = New-Object char[] $Value.Length
    $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Value)
    try {
        [System.Runtime.InteropServices.Marshal]::Copy($ptr, $chars, 0, $Value.Length)
    }
    finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr)
    }
    return , $chars
}

function ConvertFrom-SecureBase64Key {
    param(
        [Parameter(Mandatory = $true)][System.Security.SecureString]$Value,
        [Parameter(Mandatory = $true)][string]$Name,
        [int]$MinimumLength = 32,
        [int]$ExactLength = 0
    )
    $chars = Get-SecureStringChars -Value $Value
    try {
        try {
            $bytes = [Convert]::FromBase64CharArray($chars, 0, $chars.Length)
        }
        catch {
            throw "Geheimnis '$Name' ist kein gültiger Base64-Wert."
        }
    }
    finally {
        [Array]::Clear($chars, 0, $chars.Length)
    }
    if ($ExactLength -gt 0 -and $bytes.Length -ne $ExactLength) {
        [Array]::Clear($bytes, 0, $bytes.Length)
        throw "Geheimnis '$Name' muss genau $ExactLength Byte lang sein."
    }
    if ($bytes.Length -lt $MinimumLength) {
        [Array]::Clear($bytes, 0, $bytes.Length)
        throw "Geheimnis '$Name' muss mindestens $MinimumLength Byte lang sein."
    }
    return , $bytes
}

function ConvertFrom-SecureUtf8 {
    param([Parameter(Mandatory = $true)][System.Security.SecureString]$Value)
    $chars = Get-SecureStringChars -Value $Value
    try {
        return , ([System.Text.Encoding]::UTF8.GetBytes($chars))
    }
    finally {
        [Array]::Clear($chars, 0, $chars.Length)
    }
}

# ============================================================================
# Übergabe der Geheimnisse an das Dienstkonto
#
# DPAPI CurrentUser bindet einen Blob an das Konto, das ihn schützt. Der Installer (Administrator) kann daher keine
# Blobs für das Dienstkonto erzeugen. Ablauf:
#   1. Der Installer legt je Geheimnis eine Staging-Datei <name>.staging im ACL-geschützten Secret-Verzeichnis ab,
#      DPAPI LocalMachine mit eigener Entropie (nur für die Sekunden bis zum Import).
#   2. Eine einmalige geplante Aufgabe läuft unter dem Dienstkonto, entschlüsselt die Staging-Dateien, schützt die
#      Geheimnisse mit DPAPI CurrentUser im Format des FileSecretStore (<name>.secret) und löscht die Staging-Dateien.
#   3. Der Installer entfernt die Aufgabe und eventuell übrig gebliebene Staging-Dateien in jedem Fall.
# Das Skript der Aufgabe enthält keine Geheimnisse (nur Funktionen und den Verzeichnispfad).
# ============================================================================

$script:StagingEntropyPrefix = 'SmbFileAuditMonitor.Staging:'

function Get-StagingEntropy {
    param([Parameter(Mandatory = $true)][string]$Name)
    return [System.Text.Encoding]::UTF8.GetBytes($script:StagingEntropyPrefix + (Get-NormalizedSecretName -Name $Name))
}

function Protect-DpapiBytes {
    # Windows-Adapter: DPAPI-Schutz
    param([Parameter(Mandatory = $true)][byte[]]$Data, [Parameter(Mandatory = $true)][byte[]]$Entropy,
        [Parameter(Mandatory = $true)][ValidateSet('CurrentUser', 'LocalMachine')][string]$Scope)
    try { Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue } catch { }
    return , [System.Security.Cryptography.ProtectedData]::Protect($Data, $Entropy,
        [System.Security.Cryptography.DataProtectionScope]::$Scope)
}

function Unprotect-DpapiBytes {
    # Windows-Adapter: DPAPI-Entschlüsselung
    param([Parameter(Mandatory = $true)][byte[]]$Blob, [Parameter(Mandatory = $true)][byte[]]$Entropy,
        [Parameter(Mandatory = $true)][ValidateSet('CurrentUser', 'LocalMachine')][string]$Scope)
    try { Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue } catch { }
    return , [System.Security.Cryptography.ProtectedData]::Unprotect($Blob, $Entropy,
        [System.Security.Cryptography.DataProtectionScope]::$Scope)
}

function Write-NewFileBytes {
    # Legt eine Datei exklusiv neu an (nie eine vorhandene Datei oder einen Link öffnen)
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][byte[]]$Bytes)
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None)
    try {
        $stream.Write($Bytes, 0, $Bytes.Length)
        $stream.Flush($true)
    }
    finally {
        $stream.Dispose()
    }
}

function Write-StagedSecret {
    # Installer-Seite: Staging-Datei für den Import unter dem Dienstkonto
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][byte[]]$Secret)
    $key = Get-NormalizedSecretName -Name $Name
    $path = Join-Path $Directory ($key + '.staging')
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    $blob = Protect-DpapiBytes -Data $Secret -Entropy (Get-StagingEntropy -Name $key) -Scope LocalMachine
    Write-NewFileBytes -Path $path -Bytes $blob
}

function Import-StagedSecrets {
    # Läuft unter dem Dienstkonto: Staging-Dateien -> <name>.secret (DPAPI CurrentUser, Header, Entropie je Name)
    param([Parameter(Mandatory = $true)][string]$Directory)
    $failed = New-Object System.Collections.Generic.List[string]
    foreach ($file in @(Get-ChildItem -LiteralPath $Directory -Filter '*.staging' -File)) {
        $key = [System.IO.Path]::GetFileNameWithoutExtension($file.Name)
        $plain = $null
        $payload = $null
        $temp = $null
        try {
            $key = Get-NormalizedSecretName -Name $key
            $staged = [System.IO.File]::ReadAllBytes($file.FullName)
            $plain = Unprotect-DpapiBytes -Blob $staged -Entropy (Get-StagingEntropy -Name $key) -Scope LocalMachine
            $payload = ConvertTo-SecretPayload -Secret $plain
            $blob = Protect-DpapiBytes -Data $payload -Entropy (Get-SecretEntropy -Name $key) -Scope CurrentUser
            $target = Join-Path $Directory ($key + '.secret')
            $temp = $target + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
            Write-NewFileBytes -Path $temp -Bytes $blob
            if (Test-Path -LiteralPath $target) {
                [System.IO.File]::Replace($temp, $target, [NullString]::Value)
            }
            else {
                [System.IO.File]::Move($temp, $target)
            }
        }
        catch {
            $failed.Add($key)
        }
        finally {
            if ($null -ne $plain) { [Array]::Clear($plain, 0, $plain.Length) }
            if ($null -ne $payload) { [Array]::Clear($payload, 0, $payload.Length) }
            if ($temp -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Force }
            if (Test-Path -LiteralPath $file.FullName) { Remove-Item -LiteralPath $file.FullName -Force }
        }
    }
    if ($failed.Count -gt 0) {
        throw "Geheimnisse konnten nicht importiert werden: $($failed -join ', ')"
    }
}

function Get-SecretImportScript {
    # Eigenständiges Skript (Windows PowerShell 5.1) für die geplante Aufgabe unter dem Dienstkonto; ohne Geheimnisse
    param([Parameter(Mandatory = $true)][string]$Directory)
    $names = @('Get-NormalizedSecretName', 'Get-SecretEntropy', 'Get-StagingEntropy', 'ConvertTo-SecretPayload',
        'Protect-DpapiBytes', 'Unprotect-DpapiBytes', 'Write-NewFileBytes', 'Import-StagedSecrets')
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('Set-StrictMode -Version Latest')
    $lines.Add("`$ErrorActionPreference = 'Stop'")
    $lines.Add("`$script:SecretEntropyPrefix = '$($script:SecretEntropyPrefix)'")
    $lines.Add("`$script:StagingEntropyPrefix = '$($script:StagingEntropyPrefix)'")
    foreach ($name in $names) {
        $body = (Get-Item -LiteralPath "Function:\$name").ScriptBlock.ToString()
        $lines.Add("function $name {$body}")
    }
    $quoted = $Directory.Replace("'", "''")
    $lines.Add("try { Import-StagedSecrets -Directory '$quoted'; exit 0 } catch { exit 1 }")
    return ($lines -join "`n")
}

# ============================================================================
# Reine Konfigurationslogik
# ============================================================================

# Bekannte, umgebungsunabhängige Windows-SIDs (keine Domänen- oder Host-SIDs)
$script:SystemSid = 'S-1-5-18'
$script:AdministratorsSid = 'S-1-5-32-544'
$script:EventLogReadersSid = 'S-1-5-32-573'
# GUID der Default Domain Controllers Policy (in jeder Domäne gleich, keine Domänen-ID)
$script:DefaultDcPolicyGuid = '{6AC1786C-016F-11D2-945F-00C04fB984F9}'
$script:DefaultDcPolicyName = 'Default Domain Controllers Policy'

function Test-DomainControllerRole {
    # Win32_ComputerSystem.DomainRole: 0/1 Arbeitsstation, 2/3 Server, 4 Backup-DC, 5 primärer DC
    param([Parameter(Mandatory = $true)][int]$DomainRole)
    return $DomainRole -ge 4
}

function Test-UserRightDefined {
    # Legt eine Sicherheitsvorlage (GptTmpl.inf) das Benutzerrecht fest (auch mit leerer Liste)?
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$PolicyLines, [Parameter(Mandatory = $true)][string]$Right)
    foreach ($line in $PolicyLines) { if ($line -match "^\s*$([regex]::Escape($Right))\s*=") { return $true } }
    return $false
}

function Get-DcPolicyRightConflicts {
    # Benutzerrechte, deren Zustand auf einem DC von der GPO Default Domain Controllers Policy überschrieben würde.
    # Present: GPO legt das Recht ohne das Dienstkonto fest (Vergabe hält nicht). Absent: GPO enthält das Dienstkonto noch.
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$PolicyLines,
        [Parameter(Mandatory = $true)][string[]]$Rights,
        [Parameter(Mandatory = $true)][string]$Sid,
        [string]$Account,
        [Parameter(Mandatory = $true)][ValidateSet('Present', 'Absent')][string]$Expect
    )
    $conflicts = New-Object System.Collections.Generic.List[string]
    foreach ($right in $Rights) {
        if (-not (Test-UserRightDefined -PolicyLines $PolicyLines -Right $right)) { continue }
        $entries = @(Get-UserRightSids -SeceditLines $PolicyLines -Right $right)
        $listed = ($entries -contains $Sid) -or ($Account -and $entries -contains $Account)
        if (($Expect -eq 'Present' -and -not $listed) -or ($Expect -eq 'Absent' -and $listed)) { $conflicts.Add($right) }
    }
    return [string[]]$conflicts
}

function Get-ServiceAccountKind {
    # System = lokales Systemkonto, Gmsa = gruppenverwaltetes Dienstkonto (ohne Passwort), User = Konto mit Passwort
    param([AllowEmptyString()][string]$Account)
    if ([string]::IsNullOrWhiteSpace($Account)) { throw "Kein Dienstkonto angegeben." }
    if (@('LocalSystem', 'SYSTEM', 'NT AUTHORITY\SYSTEM', '.\LocalSystem') -contains $Account) { return 'System' }
    if ($Account -like 'NT SERVICE\*' -or $Account -like 'NT AUTHORITY\*') {
        throw "Dienstkonto '$Account' wird nicht unterstützt (virtuelle bzw. eingeschränkte Konten können die DPAPI-Geheimnisse nicht über eine geplante Aufgabe anlegen). Zulässig: LocalSystem, gMSA oder Dienstbenutzer mit Passwort."
    }
    if ($Account.EndsWith('$')) { return 'Gmsa' }
    return 'User'
}

function Get-ScStartName {
    param([Parameter(Mandatory = $true)][string]$Account)
    if ((Get-ServiceAccountKind -Account $Account) -eq 'System') { return 'LocalSystem' }
    return $Account
}

function Get-StopTimeoutMilliseconds {
    param([Parameter(Mandatory = $true)][int]$ShutdownDeadlineSeconds)
    return ($ShutdownDeadlineSeconds + 15) * 1000
}

function Get-ServiceEnvironmentEntries {
    # Umgebungsvariablen des Dienstes (REG_MULTI_SZ "Environment"); nie Geheimnisse
    param(
        [Parameter(Mandatory = $true)][string]$Environment,
        [string]$DisplayName,
        [string]$ConnectionString,
        [string]$DataDirectory,
        [string]$LogDirectory
    )
    $entries = New-Object System.Collections.Generic.List[string]
    $entries.Add("DOTNET_ENVIRONMENT=$Environment")
    if ($ConnectionString) {
        if ($ConnectionString -match '(?i)(^|;)\s*(password|pwd)\s*=') {
            throw "Die Verbindungszeichenfolge darf kein Passwort enthalten; das SQL-Passwort gehört in den Secret-Store (-SqlPassword)."
        }
        $entries.Add("ConnectionStrings__FileAudit=$ConnectionString")
    }
    if ($DisplayName) { $entries.Add("ServerIdentity__DisplayName=$DisplayName") }
    if ($DataDirectory) { $entries.Add("Paths__DataDirectory=$DataDirectory") }
    if ($LogDirectory) { $entries.Add("Paths__LogDirectory=$LogDirectory") }
    return [string[]]($entries | Sort-Object { $_ } -CaseSensitive:$false)
}

function Test-ProgramDataPath {
    # Absoluter Windows-Pfad echt unterhalb von %ProgramData%, ohne . oder ..-Glieder (rein textuell, plattformneutral)
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$ProgramData)
    if ($Path -notmatch '^[A-Za-z]:\\') { return $false }
    foreach ($segment in $Path.Split('\')) {
        if ($segment -eq '.' -or $segment -eq '..') { return $false }
    }
    $root = $ProgramData.TrimEnd('\') + '\'
    $candidate = $Path.TrimEnd('\')
    return ($candidate.Length -gt $root.Length -and $candidate.StartsWith($root, [StringComparison]::OrdinalIgnoreCase))
}

function Get-DirectoryAclViolations {
    # Richtlinie wie SecretDirectoryPolicy: Besitzer SYSTEM/Administratoren, Vererbung aus,
    # erlaubende Einträge nur für SYSTEM, Administratoren und Dienstkonto, alle drei vorhanden
    param([Parameter(Mandatory = $true)]$Acl, [Parameter(Mandatory = $true)][string]$ServiceAccountSid)
    $allowed = @($script:SystemSid, $script:AdministratorsSid, $ServiceAccountSid)
    $violations = New-Object System.Collections.Generic.List[string]
    if (@($script:SystemSid, $script:AdministratorsSid) -notcontains $Acl.OwnerSid) {
        $violations.Add("Besitzer ist $($Acl.OwnerSid), erwartet SYSTEM oder Administratoren.")
    }
    if (-not $Acl.AccessRulesProtected) { $violations.Add('Vererbung ist nicht abgeschaltet.') }
    foreach ($ace in @($Acl.Aces)) {
        if ($ace.IsAllow -and $allowed -notcontains $ace.Sid) {
            $suffix = ''
            if ($ace.IsInherited) { $suffix = ' (geerbt)' }
            $violations.Add("Unzulässiger Zugriff für $($ace.Sid)$suffix.")
        }
    }
    foreach ($sid in $allowed | Select-Object -Unique) {
        if (-not (@($Acl.Aces) | Where-Object { $_.IsAllow -and -not $_.IsInherited -and $_.Sid -eq $sid })) {
            $violations.Add("Vollzugriff für $sid fehlt.")
        }
    }
    return [string[]]$violations
}

function Test-AccessMaskGrantsWrite {
    # Wie SecretAccessMask.GrantsWrite (fail-closed): nur bekannte Lese-, Ausführ- und Synchronisierungsbits gelten als
    # lesend; GENERIC_READ/GENERIC_EXECUTE bilden nur auf diese ab, alles andere zählt als Schreib-/Anlegerecht
    param([Parameter(Mandatory = $true)][int64]$Mask)
    $value = $Mask -band [int64]4294967295
    $specific = $value -band (-bnot ([int64]2147483648 -bor [int64]536870912))
    $knownReadOnly = [int64](0x1 -bor 0x8 -bor 0x20 -bor 0x80 -bor 0x20000 -bor 0x100000)
    return (($specific -band (-bnot $knownReadOnly)) -ne 0)
}

function Get-AceAccessMask {
    # Rohe Maske eines ACE; fehlt sie, gilt Vollzugriff (fail-closed)
    param([Parameter(Mandatory = $true)]$Ace)
    if ($Ace.PSObject.Properties['AccessMask']) { return [int64]$Ace.AccessMask }
    return [int64]0x1F01FF
}

function Resolve-AccountNameToSid {
    # Kontoname -> SID; $null, wenn nicht auflösbar
    param([Parameter(Mandatory = $true)][string]$Name)
    try { return (New-Object System.Security.Principal.NTAccount $Name).Translate([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $null }
}

function Get-UserRightSids {
    # Liest die SIDs eines Benutzerrechts aus einem secedit-Export. secedit schreibt auflösbare Konten (z. B. gMSAs)
    # mit Namen statt *SID; diese werden in SIDs übersetzt, damit ein erneuter Lauf das Recht als vorhanden erkennt.
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$SeceditLines, [Parameter(Mandatory = $true)][string]$Right)
    foreach ($line in $SeceditLines) {
        if ($line -match "^\s*$([regex]::Escape($Right))\s*=\s*(.*)$") {
            return [string[]]@($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object {
                    if ($_.StartsWith('*')) { $_.TrimStart('*') }
                    else { $sid = Resolve-AccountNameToSid -Name $_; if ($sid) { $sid } else { $_ } }
                })
        }
    }
    return [string[]]@()
}

function ConvertTo-UserRightInf {
    param([Parameter(Mandatory = $true)][string]$Right, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Sids)
    # SIDs mit Stern, nicht auflösbare Kontonamen aus dem Export unverändert
    $list = ($Sids | ForEach-Object { if ($_ -match '^S-1-') { "*$_" } else { $_ } }) -join ','
    return @(
        '[Unicode]', 'Unicode=yes',
        '[Version]', 'signature="$CHICAGO$"', 'Revision=1',
        '[Privilege Rights]', "$Right = $list"
    ) -join "`r`n"
}

function ConvertTo-CommandLineArgument {
    # Quotiert ein Argument nach den Regeln der C-Laufzeit (CommandLineToArgvW), unabhängig von der PowerShell-Version
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($c in $Value.ToCharArray()) {
        if ($c -eq '\') { $backslashes++; continue }
        if ($c -eq '"') {
            [void]$sb.Append([char]'\', 2 * $backslashes + 1)
        }
        elseif ($backslashes -gt 0) {
            [void]$sb.Append([char]'\', $backslashes)
        }
        $backslashes = 0
        [void]$sb.Append($c)
    }
    if ($backslashes -gt 0) { [void]$sb.Append([char]'\', 2 * $backslashes) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Test-FailureActions {
    # Prüft den Registry-Wert FailureActions (SERVICE_FAILURE_ACTIONS): Rücksetzung 86400 s, nur restart/5000
    param([AllowNull()][byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -lt 28) { return $false }
    if ([BitConverter]::ToUInt32($Bytes, 0) -ne 86400) { return $false }
    $count = [BitConverter]::ToUInt32($Bytes, 12)
    if ($count -lt 1 -or $Bytes.Length -lt 20 + 8 * $count) { return $false }
    for ($n = 0; $n -lt $count; $n++) {
        $offset = 20 + 8 * $n
        if ([BitConverter]::ToUInt32($Bytes, $offset) -ne 1) { return $false }
        if ([BitConverter]::ToUInt32($Bytes, $offset + 4) -ne 5000) { return $false }
    }
    return $true
}

function Join-WindowsPath {
    param([Parameter(Mandatory = $true)][string]$Parent, [Parameter(Mandatory = $true)][string]$Child)
    return $Parent.TrimEnd('\') + '\' + $Child.TrimStart('\')
}

function Get-WindowsDirectoryChain {
    # Alle Verzeichnisse von unterhalb $Root (einschließlich $Root) bis $Path, rein textuell
    param([Parameter(Mandatory = $true)][string]$Root, [Parameter(Mandatory = $true)][string]$Path)
    $chain = New-Object System.Collections.Generic.List[string]
    $current = $Root.TrimEnd('\')
    $chain.Add($current)
    $relative = $Path.TrimEnd('\').Substring($current.Length).Trim('\')
    if ($relative) {
        foreach ($segment in $relative.Split('\')) {
            $current = $current + '\' + $segment
            $chain.Add($current)
        }
    }
    return [string[]]$chain
}

# ============================================================================
# Windows-Adapter (dünn; in den Pester-Tests gemockt)
# ============================================================================

function Write-InstallStep {
    param([Parameter(Mandatory = $true)][string]$Message)
    Write-Host "[install-service] $Message"
}

function Test-IsAdministrator {
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ProgramDataPath { return [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData) }

function Get-ProgramFilesPath { return $env:ProgramFiles }

function Test-PublishedExecutable {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Test-Path -LiteralPath $Path -PathType Leaf)
}

function Invoke-ScExe {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $env:SystemRoot 'System32\sc.exe'
    $psi.Arguments = ($Arguments | ForEach-Object { ConvertTo-CommandLineArgument -Value $_ }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($psi)
    $output = $process.StandardOutput.ReadToEnd() + $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    return [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $output }
}

function Get-WatcherServiceConfig {
    param([Parameter(Mandatory = $true)][string]$Name)
    $svc = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $Name.Replace("'", "''")) -ErrorAction SilentlyContinue
    if ($null -eq $svc) { return $null }
    return @{ PathName = $svc.PathName; StartName = $svc.StartName; StartMode = $svc.StartMode; State = $svc.State }
}

function Set-ServiceLogon {
    # Setzt das Anmeldekonto über WMI (Win32_Service.Change); das Passwort steht nie in einer Befehlszeile
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$StartName,
        [System.Security.SecureString]$Password)
    $svc = Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f $Name.Replace("'", "''"))
    $plain = ''
    if ($null -ne $Password) { $plain = (New-Object System.Net.NetworkCredential('', $Password)).Password }
    try {
        $result = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ StartName = $StartName; StartPassword = $plain }
    }
    finally {
        $plain = $null
    }
    if ($result.ReturnValue -ne 0) { throw "Anmeldekonto des Dienstes konnte nicht gesetzt werden (Win32_Service.Change: $($result.ReturnValue))." }
}

function Get-RegistryValue {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name)
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    return $item.$Name
}

function Set-RegistryValue {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Value, [Parameter(Mandatory = $true)][string]$Type)
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

function Remove-RegistryValue {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Name)
    Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
}

function Resolve-AccountSid {
    param([Parameter(Mandatory = $true)][string]$Account)
    if ((Get-ServiceAccountKind -Account $Account) -eq 'System') { return $script:SystemSid }
    $nt = New-Object System.Security.Principal.NTAccount($Account)
    return $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
}

function Get-LocalGroupMemberSids {
    param([Parameter(Mandatory = $true)][string]$GroupSid)
    return [string[]]@(Get-LocalGroupMember -SID $GroupSid -ErrorAction Stop | ForEach-Object { $_.SID.Value })
}

function Add-LocalGroupMemberSid {
    param([Parameter(Mandatory = $true)][string]$GroupSid, [Parameter(Mandatory = $true)][string]$MemberSid)
    Add-LocalGroupMember -SID $GroupSid -Member $MemberSid -ErrorAction Stop
}

function Remove-LocalGroupMemberSid {
    param([Parameter(Mandatory = $true)][string]$GroupSid, [Parameter(Mandatory = $true)][string]$MemberSid)
    Remove-LocalGroupMember -SID $GroupSid -Member $MemberSid -ErrorAction Stop
}

function Get-ComputerDomainRole {
    return [int](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole
}

function Resolve-SidName {
    # Kontoname ohne Domänen-/BUILTIN-Präfix in der Sprache des Systems (z. B. Ereignisprotokollleser)
    param([Parameter(Mandatory = $true)][string]$Sid)
    $name = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value
    return $name.Substring($name.LastIndexOf('\') + 1)
}

function Get-AdsiGroup {
    # Auf einem DC liefert der WinNT-Provider die domänenlokale Builtin-Gruppe (CN=Builtin) unter dem Rechnernamen
    param([Parameter(Mandatory = $true)][string]$GroupName)
    $group = [ADSI]('WinNT://{0}/{1},group' -f $env:COMPUTERNAME, $GroupName)
    if ($null -eq $group.Path -or -not $group.Name) { throw "Gruppe '$GroupName' wurde über ADSI nicht gefunden." }
    return $group
}

function Get-AdsiGroupMemberSids {
    param([Parameter(Mandatory = $true)][string]$GroupName)
    $group = Get-AdsiGroup -GroupName $GroupName
    return [string[]]@(@($group.psbase.Invoke('Members')) | ForEach-Object {
        $bytes = [byte[]]$_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
        (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
    })
}

function Add-AdsiGroupMemberSid {
    param([Parameter(Mandatory = $true)][string]$GroupName, [Parameter(Mandatory = $true)][string]$MemberSid)
    (Get-AdsiGroup -GroupName $GroupName).Add("WinNT://$MemberSid")
}

function Remove-AdsiGroupMemberSid {
    param([Parameter(Mandatory = $true)][string]$GroupName, [Parameter(Mandatory = $true)][string]$MemberSid)
    (Get-AdsiGroup -GroupName $GroupName).Remove("WinNT://$MemberSid")
}

function Get-DomainControllerPolicyLines {
    # GptTmpl.inf der Default Domain Controllers Policy über die SYSVOL-Freigabe des DCs; $null, wenn nicht lesbar
    try {
        $domain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Domain
        $path = '\\{0}\SYSVOL\{1}\Policies\{2}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf' -f $env:COMPUTERNAME, $domain, $script:DefaultDcPolicyGuid
        if (-not (Test-Path -LiteralPath $path)) { return $null }
        return [string[]](Get-Content -LiteralPath $path -ErrorAction Stop)
    }
    catch {
        return $null
    }
}

function Export-SeceditUserRights {
    $file = Join-Path $env:TEMP ('sfam-rights-' + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        & secedit.exe /export /areas USER_RIGHTS /cfg $file /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /export fehlgeschlagen (Exitcode $LASTEXITCODE)." }
        return [string[]](Get-Content -LiteralPath $file -Encoding Unicode)
    }
    finally {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
}

function Import-SeceditUserRights {
    param([Parameter(Mandatory = $true)][string]$InfContent)
    $base = Join-Path $env:TEMP ('sfam-rights-' + [guid]::NewGuid().ToString('N'))
    try {
        Set-Content -LiteralPath "$base.inf" -Value $InfContent -Encoding Unicode
        & secedit.exe /configure /db "$base.sdb" /cfg "$base.inf" /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /configure fehlgeschlagen (Exitcode $LASTEXITCODE)." }
    }
    finally {
        foreach ($ext in '.inf', '.sdb', '.jfm') { Remove-Item -LiteralPath "$base$ext" -Force -ErrorAction SilentlyContinue }
    }
}

function Get-DirectoryAclState {
    # $null, wenn das Verzeichnis fehlt; sonst Besitzer, Vererbungsschutz und Einträge als SIDs
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return $null }
    $acl = Get-Acl -LiteralPath $Path
    $aces = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object {
            [pscustomobject]@{ Sid = $_.IdentityReference.Value
                IsAllow = ($_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow)
                IsInherited = $_.IsInherited
                AccessMask = [int64][int]$_.FileSystemRights }
        })
    return [pscustomobject]@{
        OwnerSid             = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        AccessRulesProtected = $acl.AreAccessRulesProtected
        Aces                 = $aces
    }
}

function New-ProtectedDirectorySecurityDescriptor {
    # Windows-Adapter: Sicherheitsbeschreibung (selbstrelativ) wie WindowsSecretPathInspector.CreateProtected:
    # Vererbung aus, Vollzugriff nur für die angegebenen SIDs, Besitzer Administratoren
    param([Parameter(Mandatory = $true)][string[]]$Sids)
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in $Sids) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)),
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($script:AdministratorsSid)))
    return , $security.GetSecurityDescriptorBinaryForm()
}

function Set-ProtectedDirectoryAcl {
    # Setzt Besitzer und geschützte DACL ausschließlich über die Handle-Kette (Set-DirectoryAclByHandle). Mit -Create
    # wird ein fehlendes Verzeichnis relativ zum Eltern-Handle direkt mit dieser DACL angelegt (kein Zeitfenster mit
    # geerbten Rechten, kein Anlegen per Pfad).
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string[]]$Sids, [switch]$Create,
        [string[]]$AllowedOwnerSids = @($script:SystemSid, $script:AdministratorsSid))
    $descriptor = New-ProtectedDirectorySecurityDescriptor -Sids $Sids
    Set-DirectoryAclByHandle -Path $Path -SecurityDescriptor $descriptor -Create:$Create -AllowedOwnerSids $AllowedOwnerSids
}

function ConvertTo-NormalizedWindowsPath {
    # Entfernt die Präfixe \\?\ und \\?\UNC\ (GetFinalPathNameByHandleW) sowie abschließende \
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path)
    $p = $Path
    if ($p.StartsWith('\\?\UNC\', [StringComparison]::OrdinalIgnoreCase)) { $p = '\\' + $p.Substring(8) }
    elseif ($p.StartsWith('\\?\')) { $p = $p.Substring(4) }
    return $p.TrimEnd('\')
}

function Test-WindowsPathEqual {
    # Vergleich zweier Windows-Pfade nach Normalisierung, ohne Groß-/Kleinschreibung
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Actual, [Parameter(Mandatory = $true)][string]$Expected)
    return [string]::Equals((ConvertTo-NormalizedWindowsPath -Path $Actual), (ConvertTo-NormalizedWindowsPath -Path $Expected),
        [StringComparison]::OrdinalIgnoreCase)
}

function Assert-DirectoryHandle {
    # Prüft ein frisch geöffnetes Handle: Endpfad = erwarteter Pfad, kein Reparse-Point, Verzeichnis
    param([Parameter(Mandatory = $true)]$Handle, [Parameter(Mandatory = $true)][string]$ExpectedPath)
    $final = [string](Get-HandleFinalPath -Handle $Handle)
    if (-not (Test-WindowsPathEqual -Actual $final -Expected $ExpectedPath)) {
        throw "Endpfad des Handles '$final' weicht von '$ExpectedPath' ab (Link oder Austausch in der Pfadkette); Abbruch vor jeder Änderung."
    }
    $attributes = [int64](Get-HandleAttributes -Handle $Handle)
    if ($attributes -band 0x400) { throw "'$ExpectedPath' ist ein Reparse-Point (Symlink/Junction); Abbruch vor jeder Änderung." }
    if (-not ($attributes -band 0x10)) { throw "'$ExpectedPath' ist kein Verzeichnis; Abbruch vor jeder Änderung." }
}

function Set-DirectoryAclByHandle {
    # Öffnet nur die Laufwerkswurzel per Pfad und jede weitere Komponente einzeln relativ zum Eltern-Handle (NtCreateFile
    # mit RootDirectory und FILE_OPEN_REPARSE_POINT). Nach jedem Öffnen wird der Endpfad (GetFinalPathNameByHandleW) mit
    # dem erwarteten Pfad verglichen; jede Abweichung, jeder Reparse-Point und ein fremder Besitzer des Ziels brechen vor
    # dem Schreiben ab. Die Handles der Kette bleiben bis zum Ende offen (ohne FILE_SHARE_DELETE), sodass kein Glied
    # währenddessen umbenannt oder ersetzt werden kann.
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][byte[]]$SecurityDescriptor, [switch]$Create,
        [string[]]$AllowedOwnerSids = @($script:SystemSid, $script:AdministratorsSid))
    if ($Path -notmatch '^[A-Za-z]:\\[^\\]') { throw "'$Path' ist kein absoluter Pfad unterhalb einer Laufwerkswurzel." }
    $root = $Path.Substring(0, 3)
    $names = @($Path.Substring(3).TrimEnd('\').Split('\'))
    foreach ($name in $names) {
        if (-not $name -or $name -eq '.' -or $name -eq '..') { throw "Ungültige Pfadkomponente in '$Path'." }
    }
    $handles = New-Object System.Collections.Generic.List[object]
    try {
        $handle = Open-RootDirectoryHandle -Path $root
        $handles.Add($handle)
        Assert-DirectoryHandle -Handle $handle -ExpectedPath $root
        $expected = $root
        for ($n = 0; $n -lt $names.Count; $n++) {
            $last = ($n -eq $names.Count - 1)
            $expected = Join-WindowsPath $expected $names[$n]
            $open = @{ Parent = $handle; Name = $names[$n]; ForWrite = $last }
            if ($last -and $Create) { $open['Create'] = $true; $open['SecurityDescriptor'] = $SecurityDescriptor }
            $handle = Open-ChildDirectoryHandle @open
            $handles.Add($handle)
            Assert-DirectoryHandle -Handle $handle -ExpectedPath $expected
        }
        $owner = [string](Get-HandleOwnerSid -Handle $handle)
        if ($AllowedOwnerSids -notcontains $owner) {
            throw "Besitzer von '$Path' ist $owner (auf dem Handle geprüft); ACL nicht gesetzt."
        }
        Set-HandleSecurity -Handle $handle -SecurityDescriptor $SecurityDescriptor
    }
    finally {
        for ($n = $handles.Count - 1; $n -ge 0; $n--) { Close-NativeHandle -Handle $handles[$n] }
    }
}

function Initialize-DirectoryHandleType {
    if (-not ('SfamDirectoryHandle' -as [type])) { Add-Type -TypeDefinition (Get-DirectoryAclNativeSource) }
}

function Open-RootDirectoryHandle {
    # Windows-Adapter: Laufwerkswurzel per CreateFileW (FILE_FLAG_OPEN_REPARSE_POINT)
    param([Parameter(Mandatory = $true)][string]$Path)
    Initialize-DirectoryHandleType
    return [SfamDirectoryHandle]::OpenRoot($Path)
}

function Open-ChildDirectoryHandle {
    # Windows-Adapter: eine Komponente relativ zum Eltern-Handle (NtCreateFile, RootDirectory, FILE_OPEN_REPARSE_POINT)
    param([Parameter(Mandatory = $true)]$Parent, [Parameter(Mandatory = $true)][string]$Name, [switch]$Create,
        [byte[]]$SecurityDescriptor, [switch]$ForWrite)
    Initialize-DirectoryHandleType
    return [SfamDirectoryHandle]::OpenChild($Parent, $Name, [bool]$Create, $SecurityDescriptor, [bool]$ForWrite)
}

function Get-HandleFinalPath {
    # Windows-Adapter: GetFinalPathNameByHandleW
    param([Parameter(Mandatory = $true)]$Handle)
    return [SfamDirectoryHandle]::GetFinalPath($Handle)
}

function Get-HandleAttributes {
    # Windows-Adapter: Dateiattribute über GetFileInformationByHandle
    param([Parameter(Mandatory = $true)]$Handle)
    return [SfamDirectoryHandle]::GetAttributes($Handle)
}

function Get-HandleOwnerSid {
    # Windows-Adapter: Besitzer über GetSecurityInfo
    param([Parameter(Mandatory = $true)]$Handle)
    return [SfamDirectoryHandle]::GetOwnerSid($Handle)
}

function Set-HandleSecurity {
    # Windows-Adapter: Besitzer und geschützte DACL über SetSecurityInfo
    param([Parameter(Mandatory = $true)]$Handle, [Parameter(Mandatory = $true)][byte[]]$SecurityDescriptor)
    [SfamDirectoryHandle]::SetSecurity($Handle, $SecurityDescriptor)
}

function Close-NativeHandle {
    param([Parameter(Mandatory = $true)]$Handle)
    if ($Handle -is [System.IDisposable]) { $Handle.Dispose() }
}

function Test-ReparsePoint {
    # Symlink, Junction oder anderer Reparse-Point; fehlende Pfade sind keine
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $false }
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

function Get-ItemOwnerSid {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}

function Get-FileLinkNativeSource {
    # C#-Quelle (C# 5, Windows PowerShell 5.1): Anzahl harter Links über GetFileInformationByHandle
    return @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
public static class SfamFileLinkInfo {
    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle handle, out ByHandleFileInformation info);
    public static uint LinkCount(string path) {
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
            ByHandleFileInformation info;
            if (!GetFileInformationByHandle(stream.SafeFileHandle, out info)) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
            return info.NumberOfLinks;
        }
    }
}
'@
}

function Get-DirectoryAclNativeSource {
    # C#-Quelle (C# 5, Windows PowerShell 5.1): Handle-Kette ohne Link-Verfolgung. OpenRoot öffnet nur die
    # Laufwerkswurzel per Pfad; OpenChild öffnet bzw. legt jede weitere Komponente relativ zum Eltern-Handle an
    # (NtCreateFile mit OBJECT_ATTRIBUTES.RootDirectory, FILE_OPEN_REPARSE_POINT, FILE_DIRECTORY_FILE). Kinder werden
    # ohne FILE_SHARE_DELETE geöffnet: solange das Handle offen ist, kann das Verzeichnis nicht umbenannt oder gelöscht
    # werden. GetFinalPath liefert den tatsächlichen Pfad (GetFinalPathNameByHandleW), GetOwnerSid den Besitzer
    # (GetSecurityInfo), SetSecurity setzt Besitzer und geschützte DACL (SetSecurityInfo).
    return @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class SfamDirectoryHandle {
    private const uint READ_CONTROL = 0x00020000, WRITE_DAC = 0x00040000, WRITE_OWNER = 0x00080000, SYNCHRONIZE = 0x00100000;
    private const uint FILE_TRAVERSE = 0x00000020, FILE_READ_ATTRIBUTES = 0x00000080;
    private const uint FILE_SHARE_READ_WRITE = 0x3, FILE_SHARE_ALL = 0x7, OPEN_EXISTING = 3;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    private const uint FILE_OPEN = 1, FILE_OPEN_IF = 3;
    private const uint FILE_DIRECTORY_FILE = 0x00000001, FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020, FILE_OPEN_REPARSE_POINT = 0x00200000;
    private const uint OBJ_CASE_INSENSITIVE = 0x00000040;
    private const int SE_FILE_OBJECT = 1;
    private const uint OWNER_SECURITY_INFORMATION = 0x1, DACL_SECURITY_INFORMATION = 0x4, PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes {
        public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes;
        public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock { public IntPtr Status; public IntPtr Information; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation {
        public uint FileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("ntdll.dll")]
    private static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes, out IoStatusBlock ioStatus,
        IntPtr allocationSize, uint fileAttributes, uint share, uint disposition, uint options, IntPtr eaBuffer, uint eaLength);
    [DllImport("ntdll.dll")]
    private static extern int RtlNtStatusToDosError(int status);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleFileInformation info);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo, out IntPtr owner, IntPtr group,
        IntPtr dacl, IntPtr sacl, out IntPtr securityDescriptor);
    [DllImport("advapi32.dll")]
    private static extern uint SetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo, byte[] owner, IntPtr group, byte[] dacl, IntPtr sacl);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    public static SafeFileHandle OpenRoot(string path) {
        SafeFileHandle handle = CreateFileW(path, READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE, FILE_SHARE_ALL,
            IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (handle.IsInvalid) { int error = Marshal.GetLastWin32Error(); handle.Dispose(); throw new Win32Exception(error); }
        return handle;
    }

    public static SafeFileHandle OpenChild(SafeFileHandle parent, string name, bool create, byte[] securityDescriptor, bool forWrite) {
        if (parent == null || parent.IsInvalid) { throw new ArgumentException("Ungültiges Eltern-Handle."); }
        if (string.IsNullOrEmpty(name) || name == "." || name == ".." || name.IndexOfAny(new char[] { '\\', '/', ':' }) >= 0) {
            throw new ArgumentException("Ungültige Pfadkomponente: " + name);
        }
        uint access = READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE;
        if (forWrite) { access |= WRITE_DAC | WRITE_OWNER; }
        IntPtr buffer = Marshal.StringToHGlobalUni(name);
        IntPtr objectName = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UnicodeString)));
        IntPtr descriptor = IntPtr.Zero;
        bool added = false;
        try {
            UnicodeString unicode = new UnicodeString();
            unicode.Length = (ushort)(name.Length * 2);
            unicode.MaximumLength = unicode.Length;
            unicode.Buffer = buffer;
            Marshal.StructureToPtr(unicode, objectName, false);
            if (create && securityDescriptor != null) {
                descriptor = Marshal.AllocHGlobal(securityDescriptor.Length);
                Marshal.Copy(securityDescriptor, 0, descriptor, securityDescriptor.Length);
            }
            parent.DangerousAddRef(ref added);
            ObjectAttributes attributes = new ObjectAttributes();
            attributes.Length = Marshal.SizeOf(typeof(ObjectAttributes));
            attributes.RootDirectory = parent.DangerousGetHandle();
            attributes.ObjectName = objectName;
            attributes.Attributes = OBJ_CASE_INSENSITIVE;
            attributes.SecurityDescriptor = descriptor;
            SafeFileHandle handle;
            IoStatusBlock ioStatus;
            int status = NtCreateFile(out handle, access, ref attributes, out ioStatus, IntPtr.Zero, 0, FILE_SHARE_READ_WRITE,
                create ? FILE_OPEN_IF : FILE_OPEN, FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT, IntPtr.Zero, 0);
            if (status < 0) {
                if (handle != null) { handle.Dispose(); }
                throw new Win32Exception(RtlNtStatusToDosError(status));
            }
            return handle;
        }
        finally {
            if (added) { parent.DangerousRelease(); }
            if (descriptor != IntPtr.Zero) { Marshal.FreeHGlobal(descriptor); }
            Marshal.FreeHGlobal(objectName);
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static string GetFinalPath(SafeFileHandle handle) {
        StringBuilder path = new StringBuilder(1024);
        uint length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, 0);
        if (length >= path.Capacity) {
            path = new StringBuilder((int)length + 1);
            length = GetFinalPathNameByHandleW(handle, path, (uint)path.Capacity, 0);
        }
        if (length == 0 || length >= path.Capacity) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return path.ToString();
    }

    public static uint GetAttributes(SafeFileHandle handle) {
        ByHandleFileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
        return info.FileAttributes;
    }

    public static string GetOwnerSid(SafeFileHandle handle) {
        IntPtr owner, descriptor;
        uint rc = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, out owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out descriptor);
        if (rc != 0) { throw new Win32Exception((int)rc); }
        try { return new SecurityIdentifier(owner).Value; }
        finally { LocalFree(descriptor); }
    }

    public static void SetSecurity(SafeFileHandle handle, byte[] securityDescriptor) {
        RawSecurityDescriptor raw = new RawSecurityDescriptor(securityDescriptor, 0);
        byte[] owner = new byte[raw.Owner.BinaryLength];
        raw.Owner.GetBinaryForm(owner, 0);
        byte[] dacl = new byte[raw.DiscretionaryAcl.BinaryLength];
        raw.DiscretionaryAcl.GetBinaryForm(dacl, 0);
        uint rc = SetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner, IntPtr.Zero, dacl, IntPtr.Zero);
        if (rc != 0) { throw new Win32Exception((int)rc); }
    }
}
'@
}

function Get-FileLinkCount {
    # Anzahl harter Links einer Datei (GetFileInformationByHandle)
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not ('SfamFileLinkInfo' -as [type])) { Add-Type -TypeDefinition (Get-FileLinkNativeSource) }
    return [int][SfamFileLinkInfo]::LinkCount($Path)
}

function Lock-DirectoryForDeletion {
    # Vor dem Löschen: Vollzugriff nur SYSTEM und Administratoren, Vererbung aus, Besitzer Administratoren
    # (über die Handle-Kette; der Besitzer wird auf dem Handle erneut gegen $AllowedOwnerSids geprüft)
    param([Parameter(Mandatory = $true)][string]$Path,
        [string[]]$AllowedOwnerSids = @($script:SystemSid, $script:AdministratorsSid))
    Set-ProtectedDirectoryAcl -Path $Path -Sids @($script:SystemSid, $script:AdministratorsSid) -AllowedOwnerSids $AllowedOwnerSids
}

function Get-DirectoryContentViolations {
    # Durchsucht einen vorhandenen Baum, ohne Links zu folgen: Reparse-Points, Dateien mit mehreren harten Links und
    # Einträge, deren Besitzer nicht zugelassen ist, verhindern das Weiterarbeiten (z. B. vorab untergeschobene Dateien)
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string[]]$AllowedOwnerSids)
    $violations = New-Object System.Collections.Generic.List[string]
    foreach ($child in @(Get-ChildItem -LiteralPath $Path -Force)) {
        if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            $violations.Add("'$($child.FullName)' ist ein Reparse-Point (Symlink/Junction).")
            continue
        }
        $owner = Get-ItemOwnerSid -Path $child.FullName
        if ($AllowedOwnerSids -notcontains $owner) {
            $violations.Add("Besitzer von '$($child.FullName)' ist $owner.")
        }
        if ($child -is [System.IO.DirectoryInfo]) {
            foreach ($v in @(Get-DirectoryContentViolations -Path $child.FullName -AllowedOwnerSids $AllowedOwnerSids)) { $violations.Add($v) }
        }
        else {
            $links = Get-FileLinkCount -Path $child.FullName
            if ($links -gt 1) { $violations.Add("'$($child.FullName)' hat $links harte Links.") }
        }
    }
    return [string[]]$violations
}

function Remove-LinkOnly {
    # Entfernt nur den Link selbst, nie das Ziel
    param([Parameter(Mandatory = $true)][System.IO.FileSystemInfo]$Item)
    if ($Item -is [System.IO.DirectoryInfo]) {
        try { [System.IO.Directory]::Delete($Item.FullName, $false) }
        catch { [System.IO.File]::Delete($Item.FullName) }
    }
    else {
        [System.IO.File]::Delete($Item.FullName)
    }
}

function Remove-DirectoryTree {
    # Rekursives Löschen, das keinem Reparse-Point folgt (Windows PowerShell 5.1 folgt bei Remove-Item -Recurse Junctions):
    # Links werden selbst entfernt, ihr Ziel bleibt unberührt; ist der Pfad selbst ein Link, wird nur der Link entfernt.
    # Jedes Verzeichnis wird vor dem Aufzählen auf SYSTEM/Administratoren gesperrt (kein Austausch zwischen Prüfung und Löschen).
    param([Parameter(Mandatory = $true)][string]$Path,
        [string[]]$AllowedOwnerSids = @($script:SystemSid, $script:AdministratorsSid))
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { return }
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Remove-LinkOnly -Item $item
        return
    }
    # Vor dem Sperren prüfen: nie die ACL eines fremden Verzeichnisses umschreiben
    $owner = Get-ItemOwnerSid -Path $Path
    if ($AllowedOwnerSids -notcontains $owner) {
        throw "Besitzer von '$Path' ist $owner; Abbruch vor dem Sperren, nichts gelöscht."
    }
    # Erst sperren, dann erneut prüfen und aufzählen: danach kann kein anderes Konto Einträge austauschen
    Lock-DirectoryForDeletion -Path $Path -AllowedOwnerSids $AllowedOwnerSids
    if ((Get-Item -LiteralPath $Path -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "'$Path' wurde während des Löschens durch einen Reparse-Point ersetzt; Abbruch."
    }
    foreach ($child in @(Get-ChildItem -LiteralPath $Path -Force)) {
        if ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            Remove-LinkOnly -Item $child
        }
        elseif ($child -is [System.IO.DirectoryInfo]) {
            Remove-DirectoryTree -Path $child.FullName -AllowedOwnerSids $AllowedOwnerSids
        }
        else {
            [System.IO.File]::SetAttributes($child.FullName, [System.IO.FileAttributes]::Normal)
            [System.IO.File]::Delete($child.FullName)
        }
    }
    [System.IO.Directory]::Delete($Path, $false)
}

function Test-InstallDirectoryPresent {
    param([Parameter(Mandatory = $true)][string]$Path)
    return (Test-Path -LiteralPath $Path -PathType Container)
}

function Remove-InstallDirectory {
    param([Parameter(Mandatory = $true)][string]$Path)
    Remove-DirectoryTree -Path $Path
}

function Stop-WatcherService {
    param([Parameter(Mandatory = $true)][string]$Name, [int]$TimeoutSeconds = 60)
    Stop-Service -Name $Name -Force -NoWait -ErrorAction Stop
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ((Get-Service -Name $Name).Status -ne 'Stopped') {
        if ([DateTime]::UtcNow -gt $deadline) { throw "Dienst '$Name' wurde nicht innerhalb von $TimeoutSeconds s beendet." }
        Start-Sleep -Milliseconds 500
    }
}

function Start-WatcherService {
    param([Parameter(Mandatory = $true)][string]$Name)
    Start-Service -Name $Name -ErrorAction Stop
}

function Read-SecretValue {
    param([Parameter(Mandatory = $true)][string]$Prompt)
    return (Read-Host -Prompt $Prompt -AsSecureString)
}

function Test-SecretPresent {
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][string]$Name)
    return (Test-Path -LiteralPath (Join-Path $Directory (Get-SecretFileName -Name $Name)) -PathType Leaf)
}

function Remove-StagedSecrets {
    # Entfernt übrig gebliebene Staging-Dateien und das Import-Skript
    param([Parameter(Mandatory = $true)][string]$Directory)
    if (-not (Test-Path -LiteralPath $Directory)) { return }
    Get-ChildItem -LiteralPath $Directory -Filter '*.staging' -File | Remove-Item -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $Directory 'import-secrets.ps1') -Force -ErrorAction SilentlyContinue
}

function Invoke-SecretImportTask {
    # Einmalige geplante Aufgabe unter dem Dienstkonto, die Import-StagedSecrets ausführt; liefert den Exitcode
    param(
        [Parameter(Mandatory = $true)][ValidateSet('System', 'Gmsa', 'User')][string]$Kind,
        [Parameter(Mandatory = $true)][string]$Account,
        [System.Security.SecureString]$Password,
        [Parameter(Mandatory = $true)][string]$Directory
    )
    $scriptPath = Join-Path $Directory 'import-secrets.ps1'
    Set-Content -LiteralPath $scriptPath -Value (Get-SecretImportScript -Directory $Directory) -Encoding UTF8
    $taskName = 'SmbFileAuditMonitor-SecretImport-' + [guid]::NewGuid().ToString('N')
    $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $powershell -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}"' -f $scriptPath)
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    try {
        switch ($Kind) {
            'System' {
                $principal = New-ScheduledTaskPrincipal -UserId $script:SystemSid -LogonType ServiceAccount -RunLevel Highest
                Register-ScheduledTask -TaskName $taskName -Action $action -Settings $settings -Principal $principal | Out-Null
            }
            'Gmsa' {
                $principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Password -RunLevel Limited
                Register-ScheduledTask -TaskName $taskName -Action $action -Settings $settings -Principal $principal | Out-Null
            }
            'User' {
                $plain = (New-Object System.Net.NetworkCredential('', $Password)).Password
                try {
                    Register-ScheduledTask -TaskName $taskName -Action $action -Settings $settings -User $Account -Password $plain -RunLevel Limited | Out-Null
                }
                finally {
                    $plain = $null
                }
            }
        }
        Start-ScheduledTask -TaskName $taskName
        # 267009 = läuft noch, 267011 = noch nicht gelaufen (SCHED_S_TASK_RUNNING / SCHED_S_TASK_HAS_NOT_RUN)
        $deadline = [DateTime]::UtcNow.AddMinutes(2)
        do {
            Start-Sleep -Milliseconds 500
            $state = [string](Get-ScheduledTask -TaskName $taskName).State
            $result = [int64](Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult
            $busy = $state -eq 'Running' -or $state -eq 'Queued' -or $result -eq 267009 -or $result -eq 267011
        } while ($busy -and [DateTime]::UtcNow -lt $deadline)
        if ($busy) { return -1 }
        return $result
    }
    finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

# ============================================================================
# Installationsdateien
# ============================================================================

function Get-RelativeFiles {
    param([Parameter(Mandatory = $true)][string]$Root)
    $full = (Resolve-Path -LiteralPath $Root).ProviderPath.TrimEnd([System.IO.Path]::DirectorySeparatorChar) + [System.IO.Path]::DirectorySeparatorChar
    $result = @{}
    foreach ($f in Get-ChildItem -LiteralPath $Root -Recurse -File) {
        $result[$f.FullName.Substring($full.Length)] = $f.FullName
    }
    return $result
}

function Get-InstallFileChanges {
    # Relative Pfade neuer oder geänderter Dateien (SHA-256) sowie verwaister Dateien im Ziel
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Destination)
    $src = Get-RelativeFiles -Root $Source
    $dst = @{}
    if (Test-Path -LiteralPath $Destination) { $dst = Get-RelativeFiles -Root $Destination }
    $changes = New-Object System.Collections.Generic.List[string]
    foreach ($rel in $src.Keys) {
        if (-not $dst.ContainsKey($rel) -or
            (Get-FileHash -LiteralPath $src[$rel] -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $dst[$rel] -Algorithm SHA256).Hash) {
            $changes.Add($rel)
        }
    }
    foreach ($rel in $dst.Keys) { if (-not $src.ContainsKey($rel)) { $changes.Add($rel) } }
    return [string[]]@($changes | Sort-Object)
}

function Sync-InstallFiles {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)][string]$Destination)
    if (-not $PSCmdlet.ShouldProcess($Destination, 'Dateien abgleichen')) { return }
    $src = Get-RelativeFiles -Root $Source
    if (-not (Test-Path -LiteralPath $Destination)) { New-Item -ItemType Directory -Path $Destination -Force | Out-Null }
    $changes = Get-InstallFileChanges -Source $Source -Destination $Destination
    foreach ($rel in $changes) {
        $target = Join-Path $Destination $rel
        if ($src.ContainsKey($rel)) {
            $parent = Split-Path -Parent $target
            if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
            Copy-Item -LiteralPath $src[$rel] -Destination $target -Force
        }
        else {
            Remove-Item -LiteralPath $target -Force
        }
    }
}

# ============================================================================
# Idempotente Schritte (liefern $true, wenn etwas geändert wurde)
# ============================================================================

$script:ExecutableName = 'SmbFileAuditMonitor.WatcherService.exe'
$script:ServiceDisplayName = 'SMB File Audit Monitor (Watcher)'
$script:ServiceDescription = 'Erfasst Dateioperationen auf den SMB-Freigaben dieses Servers mit dem auslösenden Benutzer.'

function Set-RegistryValueIfDifferent {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Path, [string]$Name, $Value, [string]$Type, [string]$Description)
    $current = Get-RegistryValue -Path $Path -Name $Name
    if ($null -ne $current -and ((@($current) -join "`n") -ceq (@($Value) -join "`n"))) { return $false }
    if (-not $PSCmdlet.ShouldProcess("$Path\$Name", $Description)) { return $false }
    Set-RegistryValue -Path $Path -Name $Name -Value $Value -Type $Type
    Write-InstallStep "$Description."
    return $true
}

function Set-LongPathsEnabled {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()
    return (Set-RegistryValueIfDifferent -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' `
            -Value 1 -Type DWord -Description 'LongPathsEnabled = 1 gesetzt')
}

function Set-StopTimeout {
    # Stopp-Frist des Dienststeuerungs-Managers beim Herunterfahren; wird nur angehoben, nie gesenkt
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][int]$ShutdownDeadlineSeconds)
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Control'
    $desired = Get-StopTimeoutMilliseconds -ShutdownDeadlineSeconds $ShutdownDeadlineSeconds
    $current = Get-RegistryValue -Path $path -Name 'WaitToKillServiceTimeout'
    $currentMs = 0
    if ($null -ne $current -and [int]::TryParse([string]$current, [ref]$currentMs) -and $currentMs -ge $desired) { return $false }
    if (-not $PSCmdlet.ShouldProcess("$path\WaitToKillServiceTimeout", "auf $desired ms anheben")) { return $false }
    Set-RegistryValue -Path $path -Name 'WaitToKillServiceTimeout' -Value ([string]$desired) -Type String
    Write-InstallStep "Stopp-Frist (WaitToKillServiceTimeout) auf $desired ms angehoben."
    return $true
}

function Invoke-ScChecked {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    $result = Invoke-ScExe -Arguments $Arguments
    if ($result.ExitCode -ne 0) { throw "sc.exe $($Arguments[0]) fehlgeschlagen (Exitcode $($result.ExitCode))." }
}

function Set-WatcherServiceDefinition {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$ExecutablePath,
        [Parameter(Mandatory = $true)][string]$Account,
        [System.Security.SecureString]$Password
    )
    $binPath = '"' + $ExecutablePath + '"'
    $startName = Get-ScStartName -Account $Account
    $kind = Get-ServiceAccountKind -Account $Account
    $changed = $false
    $current = Get-WatcherServiceConfig -Name $Name
    if ($null -eq $current) {
        if (-not $PSCmdlet.ShouldProcess($Name, 'Dienst anlegen')) { return $false }
        Invoke-ScChecked -Arguments @('create', $Name, 'binPath=', $binPath, 'start=', 'auto', 'DisplayName=', $script:ServiceDisplayName)
        Invoke-ScChecked -Arguments @('description', $Name, $script:ServiceDescription)
        Write-InstallStep "Dienst '$Name' angelegt."
        if ($kind -ne 'System') {
            Set-ServiceLogon -Name $Name -StartName $startName -Password $Password
            Write-InstallStep "Dienstkonto '$startName' gesetzt."
        }
        return $true
    }
    if ($current.PathName -ne $binPath -or $current.StartMode -ne 'Auto') {
        if ($PSCmdlet.ShouldProcess($Name, 'Binärpfad und Starttyp aktualisieren')) {
            Invoke-ScChecked -Arguments @('config', $Name, 'binPath=', $binPath, 'start=', 'auto')
            Write-InstallStep "Binärpfad und Starttyp des Dienstes aktualisiert."
            $changed = $true
        }
    }
    $sameAccount = ($current.StartName -eq $startName) -or
        ($kind -eq 'System' -and (Get-ServiceAccountKind -Account $current.StartName) -eq 'System')
    if (-not $sameAccount -or ($kind -eq 'User' -and $null -ne $Password)) {
        if ($PSCmdlet.ShouldProcess($Name, "Dienstkonto '$startName' setzen")) {
            Set-ServiceLogon -Name $Name -StartName $startName -Password $Password
            Write-InstallStep "Dienstkonto '$startName' gesetzt."
            $changed = $true
        }
    }
    return $changed
}

function Set-WatcherServiceRecovery {
    # Wiederherstellung: Neustart nach 5 s, auch bei Beenden mit Fehlercode (z. B. fehlendes Geheimnis)
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Name)
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $changed = $false
    if (-not (Test-FailureActions -Bytes (Get-RegistryValue -Path $key -Name 'FailureActions'))) {
        if ($PSCmdlet.ShouldProcess($Name, 'Wiederherstellung restart/5000 setzen')) {
            Invoke-ScChecked -Arguments @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/5000')
            Write-InstallStep 'Wiederherstellung: Neustart nach 5 s gesetzt.'
            $changed = $true
        }
    }
    if ((Get-RegistryValue -Path $key -Name 'FailureActionsOnNonCrashFailures') -ne 1) {
        if ($PSCmdlet.ShouldProcess($Name, 'Wiederherstellung auch bei Fehler-Exitcode')) {
            Invoke-ScChecked -Arguments @('failureflag', $Name, '1')
            $changed = $true
        }
    }
    return $changed
}

function Set-WatcherServiceEnvironment {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string[]]$Entries)
    return (Set-RegistryValueIfDifferent -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -Name 'Environment' `
            -Value $Entries -Type MultiString -Description "Dienst-Umgebung gesetzt ($(($Entries | ForEach-Object { ($_ -split '=', 2)[0] }) -join ', '))")
}

function Assert-SafeDirectoryChain {
    # Schutz vor Link-Umlenkung und vorab angelegten Verzeichnissen: kein Glied der Kette ab %ProgramData% darf ein
    # Reparse-Point sein; vorhandene Verzeichnisse unterhalb von %ProgramData% müssen SYSTEM oder Administratoren gehören
    # und dürfen niemandem außer $AllowedSids Schreib- oder Anlegerechte geben
    param([Parameter(Mandatory = $true)][string]$Root, [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$AllowedSids)
    $chain = @(Get-WindowsDirectoryChain -Root $Root -Path $Path)
    for ($n = 0; $n -lt $chain.Count; $n++) {
        $dir = $chain[$n]
        if (Test-ReparsePoint -Path $dir) {
            throw "'$dir' ist ein Reparse-Point (Symlink/Junction); Abbruch ohne Änderungen."
        }
        if ($n -eq 0) { continue }
        $state = Get-DirectoryAclState -Path $dir
        if ($null -ne $state -and @($script:SystemSid, $script:AdministratorsSid) -notcontains $state.OwnerSid) {
            throw "Besitzer von '$dir' ist $($state.OwnerSid), erwartet SYSTEM oder Administratoren (möglicherweise vorab angelegt); Abbruch ohne Änderungen."
        }
        if ($null -ne $state) {
            foreach ($ace in @($state.Aces)) {
                if ($ace.IsAllow -and $AllowedSids -notcontains $ace.Sid -and (Test-AccessMaskGrantsWrite -Mask (Get-AceAccessMask -Ace $ace))) {
                    throw "'$dir' gewährt $($ace.Sid) Schreib- oder Anlegerechte (möglicherweise vorab angelegt); Abbruch ohne Änderungen."
                }
            }
        }
    }
}

function Set-ProtectedDirectories {
    # Richtet die Verzeichnisse (Reihenfolge von oben nach unten) mit restriktiver ACL ein. Ist eine Änderung nötig:
    #   1. alle Verzeichnisse – auch bereits korrekte Vorfahren – von oben nach unten auf SYSTEM und Administratoren
    #      sperren; fehlende werden dabei relativ zum Eltern-Handle angelegt,
    #   2. Kette und vorhandenen Inhalt erneut prüfen (danach kann nur noch ein Administrator etwas austauschen),
    #   3. erst dann dem Dienstkonto seine Rechte geben.
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string[]]$Paths, [Parameter(Mandatory = $true)][string]$ServiceAccountSid,
        [Parameter(Mandatory = $true)][string]$Root, [Parameter(Mandatory = $true)][string]$Base,
        [Parameter(Mandatory = $true)][string[]]$TrustedSids)
    $adminOnly = [string[]]@($script:SystemSid, $script:AdministratorsSid)
    $final = [string[]](@($script:SystemSid, $script:AdministratorsSid, $ServiceAccountSid) | Select-Object -Unique)
    $pending = New-Object System.Collections.Generic.List[string]
    $reasons = @{}
    foreach ($path in $Paths) {
        if (Test-ReparsePoint -Path $path) { throw "'$path' ist ein Reparse-Point (Symlink/Junction); die ACL wird nicht gesetzt." }
        $state = Get-DirectoryAclState -Path $path
        if ($null -eq $state) { $pending.Add($path); $reasons[$path] = 'angelegt'; continue }
        $violations = @(Get-DirectoryAclViolations -Acl $state -ServiceAccountSid $ServiceAccountSid)
        if ($violations.Count -gt 0) { $pending.Add($path); $reasons[$path] = "korrigiert ($($violations -join ' '))" }
    }
    if ($pending.Count -eq 0) { return $false }
    if (-not $PSCmdlet.ShouldProcess($Base, "Verzeichnisse sperren und mit restriktiver ACL einrichten ($($pending -join ', '))")) { return $false }

    foreach ($path in $Paths) { Set-ProtectedDirectoryAcl -Path $path -Sids $adminOnly -Create }
    foreach ($path in $Paths) { Assert-SafeDirectoryChain -Root $Root -Path $path -AllowedSids $adminOnly }
    $contentViolations = @(Get-DirectoryContentViolations -Path $Base -AllowedOwnerSids $TrustedSids)
    if ($contentViolations.Count -gt 0) {
        throw "Inhalt von '$Base' ist nach dem Sperren nicht vertrauenswürdig; dem Dienstkonto werden keine Rechte gegeben: $($contentViolations -join ' ')"
    }
    if (@($final | Where-Object { $adminOnly -notcontains $_ }).Count -gt 0) {
        foreach ($path in $Paths) { Set-ProtectedDirectoryAcl -Path $path -Sids $final }
    }
    foreach ($path in $pending) { Write-InstallStep "Verzeichnis '$path' mit restriktiver ACL $($reasons[$path])." }
    return $true
}

function Get-EventLogReadersMemberSids {
    # Mitgliedsserver: lokale SAM-Gruppe; Domänencontroller (keine lokale SAM): domänenlokale Builtin-Gruppe per ADSI,
    # Name immer per SID aufgelöst (sprachunabhängig)
    param([switch]$DomainController)
    if ($DomainController) { return [string[]]@(Get-AdsiGroupMemberSids -GroupName (Resolve-SidName -Sid $script:EventLogReadersSid)) }
    return [string[]]@(Get-LocalGroupMemberSids -GroupSid $script:EventLogReadersSid)
}

function Add-EventLogReadersMemberSid {
    param([Parameter(Mandatory = $true)][string]$Sid, [switch]$DomainController)
    if ($DomainController) { Add-AdsiGroupMemberSid -GroupName (Resolve-SidName -Sid $script:EventLogReadersSid) -MemberSid $Sid }
    else { Add-LocalGroupMemberSid -GroupSid $script:EventLogReadersSid -MemberSid $Sid }
}

function Remove-EventLogReadersMemberSid {
    param([Parameter(Mandatory = $true)][string]$Sid, [switch]$DomainController)
    if ($DomainController) { Remove-AdsiGroupMemberSid -GroupName (Resolve-SidName -Sid $script:EventLogReadersSid) -MemberSid $Sid }
    else { Remove-LocalGroupMemberSid -GroupSid $script:EventLogReadersSid -MemberSid $Sid }
}

function Add-EventLogReadersMembership {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Sid, [switch]$DomainController)
    if ($DomainController) {
        Write-Warning 'Domänencontroller: Event Log Readers (S-1-5-32-573) ist eine domänenlokale Gruppe unter CN=Builtin; die Mitgliedschaft des Dienstkontos wirkt domänenweit auf allen Domänencontrollern.'
    }
    $members = @(Get-EventLogReadersMemberSids -DomainController:$DomainController)
    $others = @($members | Where-Object { $_ -ne $Sid })
    if ($others.Count -gt 0) {
        Write-Warning ('Die Gruppe Event Log Readers enthält {0} weitere(s) Mitglied(er); vorgesehen ist nur das Dienstkonto.' -f $others.Count)
    }
    if ($members -contains $Sid) { return $false }
    if (-not $PSCmdlet.ShouldProcess('Event Log Readers', 'Dienstkonto aufnehmen')) { return $false }
    Add-EventLogReadersMemberSid -Sid $Sid -DomainController:$DomainController
    Write-InstallStep 'Dienstkonto in Event Log Readers aufgenommen.'
    return $true
}

function Grant-UserRightToSid {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Right, [Parameter(Mandatory = $true)][string]$Sid)
    $sids = @(Get-UserRightSids -SeceditLines (Export-SeceditUserRights) -Right $Right)
    if ($sids -contains $Sid) { return $false }
    if (-not $PSCmdlet.ShouldProcess($Right, 'Benutzerrecht für das Dienstkonto vergeben')) { return $false }
    Import-SeceditUserRights -InfContent (ConvertTo-UserRightInf -Right $Right -Sids ([string[]]($sids + $Sid)))
    Write-InstallStep "Benutzerrecht $Right vergeben."
    return $true
}

function Revoke-UserRightFromSid {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Right, [Parameter(Mandatory = $true)][string]$Sid)
    $sids = @(Get-UserRightSids -SeceditLines (Export-SeceditUserRights) -Right $Right)
    if ($sids -notcontains $Sid) { return $false }
    if (-not $PSCmdlet.ShouldProcess($Right, 'Benutzerrecht des Dienstkontos entziehen')) { return $false }
    Import-SeceditUserRights -InfContent (ConvertTo-UserRightInf -Right $Right -Sids ([string[]]@($sids | Where-Object { $_ -ne $Sid })))
    Write-InstallStep "Benutzerrecht $Right entzogen."
    return $true
}

function Test-DcPolicyUserRights {
    # Auf einem DC steuert die GPO Default Domain Controllers Policy die Benutzerrechte; eine lokale Vergabe per
    # secedit wird beim nächsten Richtlinienabgleich überschrieben. Gibt die Anzahl der Befunde zurück (je eine Warnung).
    param(
        [Parameter(Mandatory = $true)][string]$Sid,
        [string]$Account,
        [Parameter(Mandatory = $true)][ValidateSet('Present', 'Absent')][string]$Expect
    )
    $rights = [string[]]@('SeSecurityPrivilege', 'SeServiceLogonRight')
    $gpo = $script:DefaultDcPolicyName
    $lines = Get-DomainControllerPolicyLines
    if ($null -eq $lines) {
        Write-Warning ('Domänencontroller: Die GPO {0} konnte nicht gelesen werden; ob die Benutzerrechte {1} für das Dienstkonto {2} erhalten bleiben bzw. entfernt sind, ist ungeprüft. Die GPO legt diese Rechte auf Domänencontrollern fest und überschreibt lokale Einstellungen; dort prüfen (Computerkonfiguration > Richtlinien > Windows-Einstellungen > Sicherheitseinstellungen > Lokale Richtlinien > Zuweisen von Benutzerrechten).' -f $gpo, ($rights -join ' und '), $Account)
        return 1
    }
    $conflicts = @(Get-DcPolicyRightConflicts -PolicyLines $lines -Rights $rights -Sid $Sid -Account $Account -Expect $Expect)
    foreach ($right in $conflicts) {
        if ($Expect -eq 'Present') {
            Write-Warning ('Domänencontroller: Die GPO {0} legt das Benutzerrecht {1} fest, ohne das Dienstkonto {2}. Die lokale Vergabe wird beim nächsten Richtlinienabgleich überschrieben; das Dienstkonto in der GPO unter Zuweisen von Benutzerrechten für {1} ergänzen.' -f $gpo, $right, $Account)
        }
        else {
            Write-Warning ('Domänencontroller: Die GPO {0} enthält das Dienstkonto {2} weiterhin im Benutzerrecht {1}; es wird beim nächsten Richtlinienabgleich wieder vergeben. Den Eintrag in der GPO entfernen.' -f $gpo, $right, $Account)
        }
    }
    return $conflicts.Count
}

function Install-WatcherSecrets {
    # Legt fehlende Geheimnisse an (bzw. ersetzt sie mit -ReplaceSecrets); Werte nur als SecureString oder Bytes im Speicher
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][string]$Account,
        [Parameter(Mandatory = $true)][string]$AccountSid,
        [System.Security.SecureString]$Password,
        [System.Security.SecureString]$SubjectKeyHmac,
        [System.Security.SecureString]$EventKeyHmac,
        [System.Security.SecureString]$SqlPassword,
        [switch]$ReplaceSecrets,
        [switch]$RegeneratePendingKey
    )
    $kind = Get-ServiceAccountKind -Account $Account

    # 1. Planen (ohne Werte zu lesen oder abzufragen)
    $plan = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @(
            @{ Name = 'Privacy.SubjectKeyHmac'; Value = $SubjectKeyHmac },
            @{ Name = 'Privacy.EventKeyHmac'; Value = $EventKeyHmac })) {
        $present = Test-SecretPresent -Directory $Directory -Name $entry.Name
        if ($present -and -not $ReplaceSecrets) {
            if ($null -ne $entry.Value) { Write-Warning "Geheimnis '$($entry.Name)' ist bereits vorhanden und wird nicht ersetzt (-ReplaceSecrets)." }
            continue
        }
        if ($present -and $null -eq $entry.Value) { continue }
        $plan.Add(@{ Name = $entry.Name; Source = 'Hmac'; Value = $entry.Value })
    }
    if ($RegeneratePendingKey -or -not (Test-SecretPresent -Directory $Directory -Name 'Privacy.PendingIdentityKey')) {
        $plan.Add(@{ Name = 'Privacy.PendingIdentityKey'; Source = 'Random'; Value = $null })
    }
    if ($null -ne $SqlPassword) {
        if ((Test-SecretPresent -Directory $Directory -Name 'Sql.Password') -and -not $ReplaceSecrets) {
            Write-Warning "Geheimnis 'Sql.Password' ist bereits vorhanden und wird nicht ersetzt (-ReplaceSecrets)."
        }
        else {
            $plan.Add(@{ Name = 'Sql.Password'; Source = 'Utf8'; Value = $SqlPassword })
        }
    }
    if ($plan.Count -eq 0) { return $false }
    $names = @($plan | ForEach-Object { $_.Name })
    if (-not $PSCmdlet.ShouldProcess($Directory, "Geheimnisse unter dem Dienstkonto ablegen ($($names -join ', '))")) { return $false }

    # 2. Werte erst jetzt lesen bzw. abfragen; Bytes nur im Speicher, danach überschrieben
    $pending = [ordered]@{}
    try {
        foreach ($item in $plan) {
            switch ($item.Source) {
                'Hmac' {
                    $value = $item.Value
                    if ($null -eq $value) { $value = Read-SecretValue -Prompt "$($item.Name) (Base64, mindestens 32 Byte, auf allen Watchern gleich)" }
                    $pending[$item.Name] = ConvertFrom-SecureBase64Key -Value $value -Name $item.Name -MinimumLength 32
                }
                'Random' {
                    $key = New-Object byte[] 32
                    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
                    try { $rng.GetBytes($key) } finally { $rng.Dispose() }
                    $pending[$item.Name] = $key
                }
                'Utf8' { $pending[$item.Name] = ConvertFrom-SecureUtf8 -Value $item.Value }
            }
        }
        if ($kind -eq 'User' -and $null -eq $Password) {
            $Password = Read-SecretValue -Prompt "Passwort des Dienstkontos '$Account'"
        }

        $batchGranted = $false
        try {
            foreach ($name in $names) { Write-StagedSecret -Directory $Directory -Name $name -Secret $pending[$name] }
            if ($kind -ne 'System') { $batchGranted = Grant-UserRightToSid -Right 'SeBatchLogonRight' -Sid $AccountSid -Confirm:$false }
            $exitCode = Invoke-SecretImportTask -Kind $kind -Account $Account -Password $Password -Directory $Directory
            if ($exitCode -ne 0) { throw "Import der Geheimnisse unter dem Dienstkonto fehlgeschlagen (Exitcode $exitCode)." }
        }
        finally {
            Remove-StagedSecrets -Directory $Directory
            if ($batchGranted) { [void](Revoke-UserRightFromSid -Right 'SeBatchLogonRight' -Sid $AccountSid -Confirm:$false) }
        }
        foreach ($name in $names) {
            if (-not (Test-SecretPresent -Directory $Directory -Name $name)) { throw "Geheimnis '$name' fehlt nach dem Import." }
        }
        Write-InstallStep "Geheimnisse im DPAPI-Secret-Store abgelegt: $($names -join ', ')."
        return $true
    }
    finally {
        foreach ($bytes in $pending.Values) { [Array]::Clear($bytes, 0, $bytes.Length) }
    }
}

# ============================================================================
# Installation und Deinstallation
# ============================================================================

function Install-Watcher {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$ServiceName = 'SmbFileAuditMonitor',
        [Parameter(Mandatory = $true)][string]$PublishPath,
        [string]$InstallPath,
        [string]$DisplayName,
        [Parameter(Mandatory = $true)][string]$Environment,
        [string]$ServiceAccount = 'LocalSystem',
        [System.Security.SecureString]$ServiceAccountPassword,
        [string]$ConnectionString,
        [string]$DataDirectory,
        [string]$LogDirectory,
        [ValidateRange(1, 3600)][int]$ShutdownDeadlineSeconds = 25,
        [System.Security.SecureString]$SubjectKeyHmac,
        [System.Security.SecureString]$EventKeyHmac,
        [System.Security.SecureString]$SqlPassword,
        [switch]$ReplaceSecrets,
        [switch]$StartService
    )
    # --- Prüfungen vor jeder Änderung ---
    if (-not (Test-IsAdministrator)) { throw 'Das Skript muss als Administrator ausgeführt werden.' }
    if ($Environment -notmatch '^[A-Za-z0-9_-]+$') { throw "Ungültiger Umgebungsname '$Environment'." }
    if ($ServiceName -notmatch '^[A-Za-z0-9_.-]+$') { throw "Ungültiger Dienstname '$ServiceName'." }
    $kind = Get-ServiceAccountKind -Account $ServiceAccount
    $programData = Get-ProgramDataPath
    $base = Join-WindowsPath $programData 'SmbFileAuditMonitor'
    if (-not $InstallPath) { $InstallPath = Join-WindowsPath (Get-ProgramFilesPath) 'SmbFileAuditMonitor\Watcher' }
    $exeSource = Join-WindowsPath $PublishPath $script:ExecutableName
    if (-not (Test-PublishedExecutable -Path $exeSource)) { throw "$($script:ExecutableName) fehlt im Veröffentlichungsverzeichnis '$PublishPath'." }
    $dataDir = $DataDirectory
    if (-not $dataDir) { $dataDir = Join-WindowsPath $base 'Watcher' }
    $logDir = $LogDirectory
    if (-not $logDir) { $logDir = Join-WindowsPath $dataDir 'logs' }
    foreach ($dir in @($dataDir, $logDir)) {
        if (-not (Test-ProgramDataPath -Path $dir -ProgramData $base)) {
            throw "Daten- und Protokollverzeichnis müssen absolute Pfade unterhalb von %ProgramData%\SmbFileAuditMonitor sein ('$dir')."
        }
    }
    $secretsDir = Join-WindowsPath $base 'secrets'
    $envEntries = Get-ServiceEnvironmentEntries -Environment $Environment -DisplayName $DisplayName `
        -ConnectionString $ConnectionString -DataDirectory $DataDirectory -LogDirectory $LogDirectory

    Write-InstallStep "Installiere Watcher-Dienst '$ServiceName' (Umgebung $Environment, Konto $ServiceAccount)."
    $changes = 0
    $current = Get-WatcherServiceConfig -Name $ServiceName
    $accountChanged = $null -ne $current -and $current.StartName -ne (Get-ScStartName -Account $ServiceAccount) -and
        -not ($kind -eq 'System' -and (Get-ServiceAccountKind -Account $current.StartName) -eq 'System')
    if ($kind -eq 'User' -and $null -eq $ServiceAccountPassword -and ($null -eq $current -or $accountChanged) -and -not $WhatIfPreference) {
        $ServiceAccountPassword = Read-SecretValue -Prompt "Passwort des Dienstkontos '$ServiceAccount'"
    }
    $sid = Resolve-AccountSid -Account $ServiceAccount
    $trusted = [string[]](@($script:SystemSid, $script:AdministratorsSid, $sid) | Select-Object -Unique)
    foreach ($leaf in @($secretsDir, $dataDir, $logDir)) { Assert-SafeDirectoryChain -Root $programData -Path $leaf -AllowedSids $trusted }
    if ($null -ne (Get-DirectoryAclState -Path $base)) {
        # Vorhandenen Inhalt prüfen, bevor Geheimnisse geschrieben oder ACLs gesetzt werden
        $contentViolations = @(Get-DirectoryContentViolations -Path $base -AllowedOwnerSids $trusted)
        if ($contentViolations.Count -gt 0) {
            throw "Inhalt von '$base' ist nicht vertrauenswürdig; Abbruch ohne Änderungen: $($contentViolations -join ' ')"
        }
    }
    if ($accountChanged -and (Test-SecretPresent -Directory $secretsDir -Name 'Privacy.PendingIdentityKey') -and -not $ReplaceSecrets) {
        throw "Das Dienstkonto ändert sich; die vorhandenen DPAPI-Geheimnisse gehören dem bisherigen Konto. Mit -ReplaceSecrets und allen Schlüsseln erneut ausführen."
    }

    # --- Systemvoraussetzungen ---
    if (Set-LongPathsEnabled) { $changes++ }
    if (Set-StopTimeout -ShutdownDeadlineSeconds $ShutdownDeadlineSeconds) { $changes++ }

    # --- Verzeichnisse mit restriktiver ACL ---
    $dirs = New-Object System.Collections.Generic.List[string]
    foreach ($leaf in @($secretsDir, $dataDir, $logDir)) {
        foreach ($d in Get-WindowsDirectoryChain -Root $base -Path $leaf) { if (-not $dirs.Contains($d)) { $dirs.Add($d) } }
    }
    if (Set-ProtectedDirectories -Paths ([string[]]$dirs) -ServiceAccountSid $sid -Root $programData -Base $base -TrustedSids $trusted) { $changes++ }

    # --- Programmdateien ---
    $wasRunning = $null -ne $current -and $current.State -eq 'Running'
    $fileChanges = @(Get-InstallFileChanges -Source $PublishPath -Destination $InstallPath)
    if ($fileChanges.Count -gt 0 -and $PSCmdlet.ShouldProcess($InstallPath, "$($fileChanges.Count) Datei(en) aktualisieren")) {
        if ($wasRunning) { Stop-WatcherService -Name $ServiceName -TimeoutSeconds ($ShutdownDeadlineSeconds + 15) }
        Sync-InstallFiles -Source $PublishPath -Destination $InstallPath -Confirm:$false
        Write-InstallStep "$($fileChanges.Count) Datei(en) nach '$InstallPath' übernommen."
        $changes++
    }
    else {
        $wasRunning = $false
    }

    # --- Dienst ---
    $exe = Join-WindowsPath $InstallPath $script:ExecutableName
    if (Set-WatcherServiceDefinition -Name $ServiceName -ExecutablePath $exe -Account $ServiceAccount -Password $ServiceAccountPassword) { $changes++ }
    if (Set-WatcherServiceRecovery -Name $ServiceName) { $changes++ }
    if (Set-WatcherServiceEnvironment -Name $ServiceName -Entries $envEntries) { $changes++ }

    # --- Rechte des Dienstkontos ---
    $dcPolicyFindings = 0
    if ($kind -eq 'System') {
        Write-InstallStep 'LocalSystem: Gruppe Event Log Readers und Benutzerrechte sind nicht erforderlich.'
    }
    else {
        $isDc = Test-DomainControllerRole -DomainRole (Get-ComputerDomainRole)
        if (Add-EventLogReadersMembership -Sid $sid -DomainController:$isDc) { $changes++ }
        if (Grant-UserRightToSid -Right 'SeSecurityPrivilege' -Sid $sid) { $changes++ }
        if (Grant-UserRightToSid -Right 'SeServiceLogonRight' -Sid $sid) { $changes++ }
        if ($isDc) { $dcPolicyFindings = Test-DcPolicyUserRights -Sid $sid -Account $ServiceAccount -Expect Present }
    }

    # --- Geheimnisse ---
    $secretArgs = @{ Directory = $secretsDir; Account = $ServiceAccount; AccountSid = $sid; Password = $ServiceAccountPassword
        SubjectKeyHmac = $SubjectKeyHmac; EventKeyHmac = $EventKeyHmac; SqlPassword = $SqlPassword
        ReplaceSecrets = $ReplaceSecrets; RegeneratePendingKey = $accountChanged }
    if (Install-WatcherSecrets @secretArgs) { $changes++ }

    # --- Start ---
    $state = Get-WatcherServiceConfig -Name $ServiceName
    if (($StartService -or $wasRunning) -and $null -ne $state -and $state.State -ne 'Running' -and $PSCmdlet.ShouldProcess($ServiceName, 'Dienst starten')) {
        Start-WatcherService -Name $ServiceName
        Write-InstallStep "Dienst '$ServiceName' gestartet."
        $changes++
    }

    $summary = 'Keine Änderungen erforderlich.'
    if ($changes -gt 0) { $summary = "Fertig ($changes Änderung(en))." }
    if ($dcPolicyFindings -gt 0) {
        $summary += (' ACHTUNG: Benutzerrechte des Dienstkontos auf dem Domänencontroller sind nicht gesichert; GPO {0} anpassen (siehe Warnungen).' -f $script:DefaultDcPolicyName)
    }
    Write-InstallStep $summary
}

function Uninstall-Watcher {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$ServiceName = 'SmbFileAuditMonitor',
        [string]$InstallPath,
        [string]$ServiceAccount,
        [switch]$PurgeData
    )
    if (-not (Test-IsAdministrator)) { throw 'Das Skript muss als Administrator ausgeführt werden.' }
    if (-not $InstallPath) { $InstallPath = Join-WindowsPath (Get-ProgramFilesPath) 'SmbFileAuditMonitor\Watcher' }
    $programData = Get-ProgramDataPath
    $base = Join-WindowsPath $programData 'SmbFileAuditMonitor'
    if ($PurgeData -and (Test-ReparsePoint -Path $programData)) {
        throw "'$programData' ist ein Reparse-Point (Symlink/Junction); Abbruch ohne Änderungen."
    }
    $changes = 0

    $current = Get-WatcherServiceConfig -Name $ServiceName
    # Zulässige Konten im Datenverzeichnis: SYSTEM, Administratoren und das (bisherige) Dienstkonto
    $trusted = @($script:SystemSid, $script:AdministratorsSid)
    $knownAccount = $ServiceAccount
    if ($null -ne $current -and $current.StartName) { $knownAccount = $current.StartName }
    if ($knownAccount) { $trusted = [string[]](@($trusted + (Resolve-AccountSid -Account $knownAccount)) | Select-Object -Unique) }
    if ($null -ne $current) {
        $account = $current.StartName
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Dienst beenden und entfernen')) {
            Stop-WatcherService -Name $ServiceName
            Invoke-ScChecked -Arguments @('delete', $ServiceName)
            Write-InstallStep "Dienst '$ServiceName' entfernt."
            $changes++
        }
        if ($account -and (Get-ServiceAccountKind -Account $account) -ne 'System') {
            $sid = Resolve-AccountSid -Account $account
            $isDc = Test-DomainControllerRole -DomainRole (Get-ComputerDomainRole)
            if (@(Get-EventLogReadersMemberSids -DomainController:$isDc) -contains $sid -and
                $PSCmdlet.ShouldProcess('Event Log Readers', 'Dienstkonto entfernen')) {
                Remove-EventLogReadersMemberSid -Sid $sid -DomainController:$isDc
                Write-InstallStep 'Dienstkonto aus Event Log Readers entfernt.'
                $changes++
            }
            foreach ($right in 'SeSecurityPrivilege', 'SeServiceLogonRight') {
                if (Revoke-UserRightFromSid -Right $right -Sid $sid) { $changes++ }
            }
            if ($isDc) { $null = Test-DcPolicyUserRights -Sid $sid -Account $account -Expect Absent }
        }
    }
    if ((Test-InstallDirectoryPresent -Path $InstallPath) -and $PSCmdlet.ShouldProcess($InstallPath, 'Programmdateien entfernen')) {
        Remove-InstallDirectory -Path $InstallPath
        Write-InstallStep "Programmdateien '$InstallPath' entfernt."
        $changes++
    }
    if ($PurgeData) {
        $baseIsLink = Test-ReparsePoint -Path $base
        if (($baseIsLink -or $null -ne (Get-DirectoryAclState -Path $base)) -and $PSCmdlet.ShouldProcess($base, 'Daten, Protokolle und Geheimnisse löschen')) {
            if (-not $baseIsLink) {
                # 1. Vor jeder Änderung prüfen (Reparse-Points, Besitzer, fremde Schreibrechte), 2. sperren (nur
                # SYSTEM/Administratoren), 3. erneut prüfen, erst danach löschen
                $adminOnly = @($script:SystemSid, $script:AdministratorsSid)
                Assert-SafeDirectoryChain -Root $programData -Path $base -AllowedSids $trusted
                Lock-DirectoryForDeletion -Path $base
                Assert-SafeDirectoryChain -Root $programData -Path $base -AllowedSids $adminOnly
                $locked = Get-DirectoryAclState -Path $base
                $foreign = @(@($locked.Aces) | Where-Object { $_.IsAllow -and $adminOnly -notcontains $_.Sid } | ForEach-Object { $_.Sid })
                if (-not $locked.AccessRulesProtected -or $foreign.Count -gt 0) {
                    throw "'$base' ist nach dem Sperren nicht ausschließlich SYSTEM und Administratoren zugänglich ($($foreign -join ', ')); Abbruch ohne Löschen."
                }
            }
            Remove-DirectoryTree -Path $base -AllowedOwnerSids $trusted
            Write-InstallStep "Daten-, Protokoll- und Secret-Verzeichnis '$base' gelöscht."
            $changes++
        }
    }
    elseif ($null -ne $current) {
        Write-InstallStep "Daten, Protokolle und Geheimnisse unter '$base' bleiben erhalten (-PurgeData löscht sie)."
    }
    if ($changes -eq 0) { Write-InstallStep 'Keine Änderungen erforderlich.' }
}

# Beim Dot-Sourcing (Pester) nur die Funktionen laden
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $ErrorActionPreference = 'Stop'
    $common = @{}
    foreach ($k in 'WhatIf', 'Confirm', 'Verbose') { if ($PSBoundParameters.ContainsKey($k)) { $common[$k] = $PSBoundParameters[$k] } }
    if ($Uninstall) {
        $uninstallArgs = @{ ServiceName = $ServiceName; InstallPath = $InstallPath; PurgeData = $PurgeData }
        if ($PSBoundParameters.ContainsKey('ServiceAccount')) { $uninstallArgs['ServiceAccount'] = $ServiceAccount }
        Uninstall-Watcher @uninstallArgs @common
    }
    else {
        $installArgs = @{}
        foreach ($k in $PSBoundParameters.Keys) {
            if (@('Uninstall', 'PurgeData', 'WhatIf', 'Confirm', 'Verbose') -notcontains $k) { $installArgs[$k] = $PSBoundParameters[$k] }
        }
        Install-Watcher @installArgs @common
    }
}
catch {
    Write-Host "[install-service] FEHLER: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
