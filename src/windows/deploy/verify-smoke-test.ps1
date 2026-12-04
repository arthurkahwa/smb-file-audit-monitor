<#
.SYNOPSIS
    Prüft die Ledger-Einträge eines Rauchtest-Laufs (smoke-test.ps1).

.DESCRIPTION
    Liest die Einträge aus dbo.FileAuditEvents, deren Pfad \_smoke\<Lauf-Id> enthält (Abfrage
    sql\smoke-ledger-rows.sql), und prüft:
      - es gibt genau diese Einträge, jeden einmal (Ids folgen der Ingest-Reihenfolge und werden nicht geprüft):
          1. Create  Laufordner
          2. Create  rauchtest.txt
          3. Update  rauchtest.txt
          4. Rename  rauchtest-umbenannt.txt          (alt: rauchtest.txt)
          5. Create  ordner
          6. Move    ordner\rauchtest-verschoben.txt  (alt: rauchtest-umbenannt.txt)
          7. Delete  ordner\rauchtest-verschoben.txt
      - die Ereigniszeiten (Timestamp) folgen dieser Reihenfolge (gleiche Zeit zulässig);
      - jede Operation ist Matched, auch Ordner-Anlagen (die SACL überwacht ListDirectory auf Ordnern, #57); mit
        -LegacyFolderAttribution dürfen Ordner-Anlagen Inferred oder NoSubject sein (SACL vor #57);
      - kein Eintrag gehört einem reservierten Subjekt (UNKNOWN, SYSTEM), außer dem Platzhalter von NoSubject;
      - alle zugeordneten Einträge (ohne NoSubject) tragen dieselbe SubjectId (ein Benutzer pro Lauf);
      - jede Umbenennung und jedes Verschieben trägt den alten Pfad;
      - jeder Pfad (auch der alte) liegt im Laufverzeichnis.
    Die Anlage von \_smoke selbst (nur beim ersten Lauf, Inferred) liegt außerhalb des Laufverzeichnisses und wird
    weder abgefragt noch geprüft.
    Gibt keine Klaridentität aus (nur SubjectId). Exitcode 0 = bestanden, 1 = nicht bestanden oder Fehler.

    Quelle der Einträge ist entweder die Datenbank (-ConnectionString, optional -Credential für einen SQL-Login) oder
    eine Ausgabedatei von sqlcmd mit -W -s "|" (-InputPath), z. B. von tools/labsql.sh.

.PARAMETER RunId
    Lauf-Id aus smoke-test.ps1 (yyyyMMdd-HHmmss).

.PARAMETER ConnectionString
    Verbindung zur Ledger-Datenbank (Leserecht auf FileAuditEvents und DataSubjects).

.PARAMETER Credential
    SQL-Login für -ConnectionString (sonst integrierte Anmeldung laut Verbindungszeichenfolge).

.PARAMETER InputPath
    Ausgabedatei von sql\smoke-ledger-rows.sql (sqlcmd -W -s "|") statt einer Datenbankverbindung.

.PARAMETER AllowedAttribution
    Zulässige Zuordnungsarten (Standard: Matched).

.PARAMETER LegacyFolderAttribution
    Ordner-Anlagen dürfen zusätzlich Inferred oder NoSubject sein (Freigabe ohne ListDirectory-Eintrag in der SACL,
    Stand vor #57; nur zum Nachprüfen alter Läufe).

.EXAMPLE
    .\verify-smoke-test.ps1 -RunId 20261022-151644 -ConnectionString 'Server=sqlserver,1433;Database=FileAuditDb;Encrypt=True' -Credential (Get-Credential)

.EXAMPLE
    src/windows/deploy/tools/labsql.sh -v RUNID=20261022-151644 src/windows/deploy/sql/smoke-ledger-rows.sql > lauf.txt
    pwsh src/windows/deploy/verify-smoke-test.ps1 -RunId 20261022-151644 -InputPath lauf.txt
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$RunId,
    [string]$ConnectionString,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$InputPath,
    [string[]]$AllowedAttribution = @('Matched'),
    [switch]$LegacyFolderAttribution
)

Set-StrictMode -Version Latest

$script:LedgerColumns = @('Id', 'Action', 'AttributionState', 'SubjectId', 'ReservedSubject', 'FilePath', 'OldFilePath', 'Timestamp')
$script:QueryPath = Join-Path (Join-Path $PSScriptRoot 'sql') 'smoke-ledger-rows.sql'

function Assert-SmokeRunId {
    param([AllowEmptyString()][string]$RunId)
    if ($RunId -cnotmatch '^\d{8}-\d{6}$') { throw "Lauf-Id '$RunId' hat nicht die Form yyyyMMdd-HHmmss." }
}

function Get-SmokeLedgerQuery {
    # Die Lauf-Id ist vorher streng geprüft (nur Ziffern und Bindestrich) und wird wie bei sqlcmd -v eingesetzt.
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$RunId)
    Assert-SmokeRunId -RunId $RunId
    $sql = [System.IO.File]::ReadAllText($script:QueryPath)
    return $sql.Replace('$(RUNID)', $RunId)
}

function ConvertFrom-SmokeTimestamp {
    # Ereigniszeit aus der Abfrage (ISO 8601, CONVERT Stil 126, UTC)
    param([Parameter(Mandatory = $true)][string]$Value)
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    return [datetime]::Parse($Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles)
}

function ConvertFrom-SqlcmdOutput {
    # Liest die Ausgabe von sqlcmd -W -s "|": Kopfzeile, Trennzeile, Datenzeilen; NULL wird zu $null.
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines)
    $header = $script:LedgerColumns -join '|'
    $start = -1
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        if ($Lines[$i].Trim() -eq $header) { $start = $i; break }
    }
    if ($start -lt 0) { throw "Kopfzeile '$header' nicht gefunden (sqlcmd mit -W -s `"|`" aufrufen)." }
    $rows = New-Object System.Collections.Generic.List[object]
    for ($i = $start + 1; $i -lt $Lines.Count; $i++) {
        $line = $Lines[$i].TrimEnd()
        if ($line -eq '' -or $line -match '^[-|]+$' -or $line -match '^\(\d+ rows? affected\)$') { continue }
        $cells = $line.Split('|')
        if ($cells.Count -ne $script:LedgerColumns.Count) {
            throw "Zeile $($i + 1) hat $($cells.Count) statt $($script:LedgerColumns.Count) Spalten."
        }
        $values = @{}
        for ($c = 0; $c -lt $cells.Count; $c++) {
            $v = $cells[$c]
            if ($v -eq 'NULL') { $v = $null }
            $values[$script:LedgerColumns[$c]] = $v
        }
        $rows.Add([pscustomobject]@{
                Id               = [long]$values.Id
                Action           = $values.Action
                AttributionState = $values.AttributionState
                SubjectId        = [long]$values.SubjectId
                ReservedSubject  = [string]$values.ReservedSubject
                FilePath         = $values.FilePath
                OldFilePath      = $values.OldFilePath
                Timestamp        = ConvertFrom-SmokeTimestamp -Value $values.Timestamp
            })
    }
    return $rows.ToArray()
}

function Get-SmokeExpectedRows {
    # Erwartete Ledger-Einträge eines Laufs in Reihenfolge (wie SmokeRunReplayTests): Pfade relativ zum Laufordner
    # \_smoke\<Lauf-Id> ('' = der Laufordner selbst); Folder = Ordner-Anlage, nur über den Elternordner belegt.
    $row = { param($Action, $Path, $OldPath, $Folder) [pscustomobject]@{ Action = $Action; Path = $Path; OldPath = $OldPath; Folder = $Folder } }
    return @(
        (& $row 'Create' '' $null $true),
        (& $row 'Create' 'rauchtest.txt' $null $false),
        (& $row 'Update' 'rauchtest.txt' $null $false),
        (& $row 'Rename' 'rauchtest-umbenannt.txt' 'rauchtest.txt' $false),
        (& $row 'Create' 'ordner' $null $true),
        (& $row 'Move' 'ordner\rauchtest-verschoben.txt' 'rauchtest-umbenannt.txt' $false),
        (& $row 'Delete' 'ordner\rauchtest-verschoben.txt' $null $false)
    )
}

function Test-SmokePathIs {
    # Pfad endet auf \_smoke\<Lauf-Id>[\<relativ>] (Groß-/Kleinschreibung egal); $null erwartet einen leeren Pfad.
    # $Relative bewusst ohne [string]: PowerShell machte aus $null sonst '' (= Laufordner).
    param([AllowNull()][string]$Path, [Parameter(Mandatory = $true)][string]$Marker, [AllowNull()]$Relative)
    if ($null -eq $Relative) { return [string]::IsNullOrEmpty($Path) }
    if ([string]::IsNullOrEmpty($Path)) { return $false }
    $suffix = if ($Relative -eq '') { $Marker } else { $Marker + '\' + $Relative }
    return $Path.EndsWith($suffix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Test-SmokePathInRun {
    # Pfad ist der Laufordner oder liegt darunter.
    param([AllowNull()][string]$Path, [Parameter(Mandatory = $true)][string]$Marker)
    if ([string]::IsNullOrEmpty($Path)) { return $false }
    $i = $Path.IndexOf($Marker, [System.StringComparison]::OrdinalIgnoreCase)
    if ($i -lt 0) { return $false }
    $end = $i + $Marker.Length
    return ($end -eq $Path.Length -or $Path[$end] -eq '\')
}

function Format-SmokeStep {
    param([Parameter(Mandatory = $true)]$Step, [Parameter(Mandatory = $true)][string]$Marker)
    $path = if ($Step.Path -eq '') { $Marker } else { $Marker + '\' + $Step.Path }
    $text = "$($Step.Action) $path"
    if ($Step.OldPath) { $text += " (alt: $Marker\$($Step.OldPath))" }
    return $text
}

function Test-SmokeLedgerRows {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$RunId,
        [string[]]$AllowedAttribution = @('Matched'),
        [switch]$LegacyFolderAttribution
    )
    Assert-SmokeRunId -RunId $RunId
    $marker = '\_smoke\' + $RunId
    $expected = @(Get-SmokeExpectedRows)
    $folderPaths = @($expected | Where-Object { $_.Folder } | ForEach-Object { $_.Path })
    $ordered = @($Rows | Sort-Object -Property { [long]$_.Id })
    $failures = New-Object System.Collections.Generic.List[string]

    if ($ordered.Count -eq 0) {
        $failures.Add('Keine Einträge zu diesem Lauf im Ledger (Dienst aktiv? Wartezeit abgelaufen?).')
    }
    else {
        # Genau die erwarteten Einträge, unabhängig von der Id: Ids folgen der Ingest-Reihenfolge, und Einträge ohne
        # Benutzer (NoSubject) kommen erst nach Ablauf der Korrelationsfrist.
        $used = @{}
        $assigned = New-Object 'object[]' $expected.Count
        for ($i = 0; $i -lt $expected.Count; $i++) {
            $e = $expected[$i]
            foreach ($r in $ordered) {
                if ($used.ContainsKey([long]$r.Id)) { continue }
                if (($r.Action -eq $e.Action) -and
                    (Test-SmokePathIs -Path $r.FilePath -Marker $marker -Relative $e.Path) -and
                    (Test-SmokePathIs -Path $r.OldFilePath -Marker $marker -Relative $e.OldPath)) {
                    $used[[long]$r.Id] = $true
                    $assigned[$i] = $r
                    break
                }
            }
            if ($null -eq $assigned[$i]) {
                $failures.Add("Schritt $($i + 1): erwartet $(Format-SmokeStep $e $marker), Eintrag fehlt.")
            }
        }
        foreach ($r in $ordered) {
            if (-not $used.ContainsKey([long]$r.Id)) {
                $found = "$($r.Action) $($r.FilePath)"
                if ($r.OldFilePath) { $found += " (alt: $($r.OldFilePath))" }
                $failures.Add("Id $($r.Id) ($($r.Action)): zusätzlicher Eintrag $found.")
            }
        }

        # Zeitfolge: Ereigniszeiten der erwarteten Schritte aufsteigend (gleiche Zeit zulässig)
        $previous = -1
        for ($i = 0; $i -lt $expected.Count; $i++) {
            if ($null -eq $assigned[$i]) { continue }
            if ($previous -ge 0 -and ([datetime]$assigned[$i].Timestamp) -lt ([datetime]$assigned[$previous].Timestamp)) {
                $failures.Add(("Zeitfolge: Schritt {0} (Id {1}, {2:o}) liegt nach Schritt {3} (Id {4}, {5:o})." -f
                        ($previous + 1), $assigned[$previous].Id, [datetime]$assigned[$previous].Timestamp,
                        ($i + 1), $assigned[$i].Id, [datetime]$assigned[$i].Timestamp))
            }
            $previous = $i
        }
    }

    foreach ($r in $ordered) {
        # Vor #57 waren Ordner-Anlagen höchstens über den Elternordner belegt (Inferred) oder gar nicht (NoSubject)
        $isFolderCreate = $r.Action -eq 'Create' -and @($folderPaths | Where-Object { Test-SmokePathIs -Path $r.FilePath -Marker $marker -Relative $_ }).Count -gt 0
        $allowed = if ($isFolderCreate -and $LegacyFolderAttribution) { @($AllowedAttribution) + 'Inferred', 'NoSubject' } else { @($AllowedAttribution) }
        if ($allowed -notcontains $r.AttributionState) {
            $failures.Add("Id $($r.Id) ($($r.Action)): Zuordnung $($r.AttributionState) statt $($allowed -join '/').")
        }
        # NoSubject-Einträge tragen ein Platzhalter-Subjekt
        if ($r.ReservedSubject -and $r.AttributionState -ne 'NoSubject') {
            $failures.Add("Id $($r.Id) ($($r.Action)): reserviertes Subjekt $($r.ReservedSubject) statt eines Benutzers.")
        }
        if (($r.Action -eq 'Rename' -or $r.Action -eq 'Move') -and [string]::IsNullOrEmpty($r.OldFilePath)) {
            $failures.Add("Id $($r.Id) ($($r.Action)): alter Pfad fehlt.")
        }
        if (-not (Test-SmokePathInRun -Path ([string]$r.FilePath) -Marker $marker)) {
            $failures.Add("Id $($r.Id) ($($r.Action)): Pfad liegt nicht unter $marker.")
        }
        if (-not [string]::IsNullOrEmpty($r.OldFilePath) -and -not (Test-SmokePathInRun -Path $r.OldFilePath -Marker $marker)) {
            $failures.Add("Id $($r.Id) ($($r.Action)): alter Pfad liegt nicht unter $marker.")
        }
    }

    $subjects = @($ordered | Where-Object { $_.AttributionState -ne 'NoSubject' } | ForEach-Object { [long]$_.SubjectId } | Sort-Object -Unique)
    if ($subjects.Count -gt 1) { $failures.Add("Mehrere SubjectIds in einem Lauf: $($subjects -join ', ').") }

    return [pscustomobject]@{
        Passed     = ($failures.Count -eq 0)
        RowCount   = $ordered.Count
        Actions    = @($ordered | ForEach-Object { $_.Action })
        SubjectIds = $subjects
        Failures   = $failures.ToArray()
    }
}

function Invoke-LedgerQuery {
    param(
        [Parameter(Mandatory = $true)][string]$ConnectionString,
        [System.Management.Automation.PSCredential]$Credential,
        [Parameter(Mandatory = $true)][string]$Query
    )
    $connection = New-Object System.Data.SqlClient.SqlConnection $ConnectionString
    try {
        if ($Credential) {
            $password = $Credential.Password.Copy()
            $password.MakeReadOnly()
            $connection.Credential = New-Object System.Data.SqlClient.SqlCredential($Credential.UserName, $password)
        }
        $connection.Open()
        $command = $connection.CreateCommand()
        $command.CommandText = $Query
        $command.CommandTimeout = 120
        $reader = $command.ExecuteReader()
        $rows = New-Object System.Collections.Generic.List[object]
        try {
            while ($reader.Read()) {
                $old = if ($reader.IsDBNull(6)) { $null } else { $reader.GetString(6) }
                $rows.Add([pscustomobject]@{
                        Id               = [long]$reader.GetValue(0)
                        Action           = $reader.GetString(1)
                        AttributionState = $reader.GetString(2)
                        SubjectId        = [long]$reader.GetValue(3)
                        ReservedSubject  = $reader.GetString(4)
                        FilePath         = $reader.GetString(5)
                        OldFilePath      = $old
                        Timestamp        = ConvertFrom-SmokeTimestamp -Value $reader.GetString(7)
                    })
            }
        }
        finally { $reader.Dispose() }
        return $rows.ToArray()
    }
    finally { $connection.Dispose() }
}

function Invoke-SmokeVerification {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$RunId,
        [string]$ConnectionString,
        [System.Management.Automation.PSCredential]$Credential,
        [string]$InputPath,
        [string[]]$AllowedAttribution = @('Matched'),
        [switch]$LegacyFolderAttribution
    )
    Assert-SmokeRunId -RunId $RunId
    if ($InputPath) {
        $rows = @(ConvertFrom-SqlcmdOutput -Lines @(Get-Content -LiteralPath $InputPath -Encoding UTF8))
    }
    elseif ($ConnectionString) {
        $rows = @(Invoke-LedgerQuery -ConnectionString $ConnectionString -Credential $Credential -Query (Get-SmokeLedgerQuery -RunId $RunId))
    }
    else {
        throw 'Entweder -InputPath (sqlcmd-Ausgabe) oder -ConnectionString angeben.'
    }

    $result = Test-SmokeLedgerRows -Rows @($rows) -AllowedAttribution $AllowedAttribution -RunId $RunId `
        -LegacyFolderAttribution:$LegacyFolderAttribution

    Write-Host "Lauf-Id:    $RunId"
    Write-Host "Einträge:   $($result.RowCount)"
    Write-Host "Aktionen:   $($result.Actions -join ', ')"
    Write-Host "SubjectIds: $($result.SubjectIds -join ', ')"
    foreach ($r in $rows) {
        Write-Host ('  {0,8} {1:yyyy-MM-dd HH:mm:ss.fff} {2,-16} {3,-10} {4}' -f $r.Id, $r.Timestamp, $r.Action, $r.AttributionState, $r.FilePath)
    }
    if ($result.Passed) {
        Write-Host 'Ergebnis:   BESTANDEN' -ForegroundColor Green
    }
    else {
        Write-Host 'Ergebnis:   NICHT BESTANDEN' -ForegroundColor Red
        foreach ($f in $result.Failures) { Write-Host "  - $f" -ForegroundColor Red }
    }
    return $result
}

# Beim Dot-Sourcing (Pester) nur die Funktionen laden
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $ErrorActionPreference = 'Stop'
    $verifyArgs = @{ RunId = $RunId; AllowedAttribution = $AllowedAttribution; LegacyFolderAttribution = $LegacyFolderAttribution }
    foreach ($k in 'ConnectionString', 'Credential', 'InputPath') {
        if ($PSBoundParameters.ContainsKey($k)) { $verifyArgs[$k] = $PSBoundParameters[$k] }
    }
    $result = Invoke-SmokeVerification @verifyArgs
    if ($result.Passed) { exit 0 } else { exit 1 }
}
catch {
    Write-Host "[verify-smoke-test] FEHLER: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
