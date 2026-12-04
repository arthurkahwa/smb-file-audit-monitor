# Pester-5-Tests: Ledger-Prüfung des Rauchtests verify-smoke-test.ps1

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'verify-smoke-test.ps1')

    $script:RunId = '20261022-151644'
    $script:T0 = [datetime]::new(2026, 10, 22, 15, 16, 44, [System.DateTimeKind]::Utc)
    $script:TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('sfam-verify-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:TempDir | Out-Null

    # Zeitstempel in Sekunden nach T0; Standard: Id (Ingest-Reihenfolge = Ereignis-Reihenfolge)
    function New-Row([long]$Id, [string]$Action, [string]$Path, [string]$OldPath = $null,
                     [string]$Attribution = 'Matched', [long]$SubjectId = 42, [string]$Reserved = '', [int]$Second = -1) {
        if ($Second -lt 0) { $Second = [int]$Id }
        [pscustomobject]@{
            Id = $Id; Action = $Action; AttributionState = $Attribution; SubjectId = $SubjectId
            ReservedSubject = $Reserved; FilePath = $Path; OldFilePath = $OldPath; Timestamp = $script:T0.AddSeconds($Second)
        }
    }

    # Vollständiger Lauf mit SACL nach #57 (ListDirectory auf Ordnern): auch Ordner-Anlagen Matched, Verschieben in
    # den Unterordner als ein Move mit altem Pfad
    function New-GoodRun {
        $b = 'C:\Shares\freigabe\_smoke\20261022-151644'
        @(
            (New-Row 1 'Create' $b),
            (New-Row 2 'Create' "$b\rauchtest.txt"),
            (New-Row 3 'Update' "$b\rauchtest.txt"),
            (New-Row 4 'Rename' "$b\rauchtest-umbenannt.txt" "$b\rauchtest.txt"),
            (New-Row 5 'Create' "$b\ordner"),
            (New-Row 6 'Move' "$b\ordner\rauchtest-verschoben.txt" "$b\rauchtest-umbenannt.txt"),
            (New-Row 7 'Delete' "$b\ordner\rauchtest-verschoben.txt")
        )
    }

    # Lauf 20261022-161610 auf dem Testserver (#57): Ordner-Anlagen ohne Security-Ereignis (NoSubject, Platzhalter-
    # Subjekt UNKNOWN), Ids in Ingest-Reihenfolge (Laufordner nach der Datei, ordner zuletzt), Zeitstempel geordnet
    function New-RealRun {
        $b = 'C:\Shares\freigabe\_smoke\20261022-151644'
        @(
            (New-Row 1 'Create' "$b\rauchtest.txt" -Second 3),
            (New-Row 2 'Create' $b -Attribution 'NoSubject' -SubjectId 1 -Reserved 'UNKNOWN' -Second 0),
            (New-Row 3 'Update' "$b\rauchtest.txt" -Second 6),
            (New-Row 4 'Rename' "$b\rauchtest-umbenannt.txt" "$b\rauchtest.txt" -Second 9),
            (New-Row 5 'Move' "$b\ordner\rauchtest-verschoben.txt" "$b\rauchtest-umbenannt.txt" -Second 12),
            (New-Row 6 'Delete' "$b\ordner\rauchtest-verschoben.txt" -Second 15),
            (New-Row 7 'Create' "$b\ordner" -Attribution 'NoSubject' -SubjectId 1 -Reserved 'UNKNOWN' -Second 12)
        )
    }
}

AfterAll {
    if (Test-Path -LiteralPath $script:TempDir) { Remove-Item -LiteralPath $script:TempDir -Recurse -Force }
}

Describe 'Assert-SmokeRunId' {
    It 'akzeptiert eine Lauf-Id aus smoke-test.ps1' {
        { Assert-SmokeRunId -RunId '20261022-151644' } | Should -Not -Throw
    }

    It 'lehnt andere Formen ab (<RunId>)' -TestCases @(
        @{ RunId = '' }, @{ RunId = '2026-10-22' }, @{ RunId = "20261022-151644'; DROP TABLE x;--" }, @{ RunId = '20261022-151644 ' }
    ) {
        param($RunId)
        { Assert-SmokeRunId -RunId $RunId } | Should -Throw '*Lauf-Id*'
    }
}

Describe 'Get-SmokeLedgerQuery' {
    It 'setzt die geprüfte Lauf-Id in das SQL-Skript ein' {
        $q = Get-SmokeLedgerQuery -RunId $script:RunId
        $q | Should -Match '20261022-151644'
        $q | Should -Not -Match '\$\(RUNID\)'
        $q | Should -Match 'FileAuditEvents'
    }

    It 'lehnt ungültige Lauf-Ids ab' {
        { Get-SmokeLedgerQuery -RunId "x'--" } | Should -Throw '*Lauf-Id*'
    }
}

Describe 'ConvertFrom-SqlcmdOutput' {
    It 'liest die Tabelle aus sqlcmd -W -s "|"' {
        $lines = @(
            'Id|Action|AttributionState|SubjectId|ReservedSubject|FilePath|OldFilePath|Timestamp',
            '--|------|----------------|---------|---------------|--------|-----------|---------',
            '4|Rename|Matched|42||C:\S\_smoke\20261022-151644\b.txt|C:\S\_smoke\20261022-151644\a.txt|2026-10-22T15:16:53.250',
            '8|Delete|Matched|42||C:\S\_smoke\20261022-151644\b.txt|NULL|2026-10-22T15:17:02'
        )
        $rows = @(ConvertFrom-SqlcmdOutput -Lines $lines)
        $rows | Should -HaveCount 2
        $rows[0].Id | Should -Be 4
        $rows[0].Action | Should -Be 'Rename'
        $rows[0].SubjectId | Should -Be 42
        $rows[0].ReservedSubject | Should -Be ''
        $rows[0].OldFilePath | Should -Be 'C:\S\_smoke\20261022-151644\a.txt'
        $rows[1].OldFilePath | Should -BeNullOrEmpty
        $rows[0].Timestamp | Should -Be ([datetime]::new(2026, 10, 22, 15, 16, 53, 250, [System.DateTimeKind]::Utc))
        $rows[0].Timestamp.Kind | Should -Be 'Utc'
        $rows[1].Timestamp | Should -Be ([datetime]::new(2026, 10, 22, 15, 17, 2, [System.DateTimeKind]::Utc))
    }

    It 'ignoriert Leerzeilen und Zeilenzähler' {
        $lines = @('', 'Id|Action|AttributionState|SubjectId|ReservedSubject|FilePath|OldFilePath|Timestamp', '--|-|-|-|-|-|-|-',
                   '1|Create|Matched|42||C:\x|NULL|2026-10-22T15:16:44.000', '', '(1 rows affected)')
        @(ConvertFrom-SqlcmdOutput -Lines $lines) | Should -HaveCount 1
    }

    It 'liefert nichts bei leerem Ergebnis' {
        $lines = @('Id|Action|AttributionState|SubjectId|ReservedSubject|FilePath|OldFilePath|Timestamp', '--|-|-|-|-|-|-|-')
        @(ConvertFrom-SqlcmdOutput -Lines $lines) | Should -HaveCount 0
    }

    It 'meldet eine fehlende Kopfzeile' {
        { ConvertFrom-SqlcmdOutput -Lines @('1|Create|Matched|42||C:\x|NULL|2026-10-22T15:16:44.000') } | Should -Throw '*Kopfzeile*'
    }

    It 'meldet Zeilen mit falscher Spaltenzahl' {
        $lines = @('Id|Action|AttributionState|SubjectId|ReservedSubject|FilePath|OldFilePath|Timestamp', '--|-|-|-|-|-|-|-', '1|Create|Matched')
        { ConvertFrom-SqlcmdOutput -Lines $lines } | Should -Throw '*Spalten*'
    }
}

Describe 'Get-SmokeExpectedRows' {
    It 'beschreibt den Lauf aus SmokeRunReplayTests in Reihenfolge' {
        $e = @(Get-SmokeExpectedRows)
        @($e | ForEach-Object { $_.Action }) | Should -Be @('Create', 'Create', 'Update', 'Rename', 'Create', 'Move', 'Delete')
        @($e | ForEach-Object { $_.Path }) | Should -Be @('', 'rauchtest.txt', 'rauchtest.txt', 'rauchtest-umbenannt.txt', 'ordner',
                                                          'ordner\rauchtest-verschoben.txt', 'ordner\rauchtest-verschoben.txt')
        @($e | ForEach-Object { $_.OldPath }) | Should -Be @($null, $null, $null, 'rauchtest.txt', $null, 'rauchtest-umbenannt.txt', $null)
        @($e | Where-Object { $_.Folder } | ForEach-Object { $_.Path }) | Should -Be @('', 'ordner')
    }
}

Describe 'Test-SmokeLedgerRows' {
    It 'besteht bei einem vollständigen, zugeordneten Lauf (auch Ordner-Anlagen Matched)' {
        $r = Test-SmokeLedgerRows -Rows (New-GoodRun) -RunId $script:RunId
        $r.Failures | Should -HaveCount 0
        $r.Passed | Should -BeTrue
        $r.RowCount | Should -Be 7
        $r.SubjectIds | Should -Be @(42)
    }

    It 'meldet Ordner-Anlagen <State> (#57: ListDirectory-Eintrag der SACL fehlt)' -TestCases @(
        @{ State = 'Inferred' }, @{ State = 'NoSubject' }
    ) {
        param($State)
        $rows = New-GoodRun
        $rows[4].AttributionState = $State
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match "Id 5.*$State"
    }

    It 'lässt mit -LegacyFolderAttribution Ordner-Anlagen Inferred zu (SACL vor #57)' {
        $rows = New-GoodRun
        $rows[0].AttributionState = 'Inferred'
        $rows[4].AttributionState = 'Inferred'
        (Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId -LegacyFolderAttribution).Passed | Should -BeTrue
    }

    It 'verlangt die Lauf-Id' {
        { Test-SmokeLedgerRows -Rows (New-GoodRun) -RunId '' } | Should -Throw '*Lauf-Id*'
    }

    It 'meldet einen leeren Lauf' {
        $r = Test-SmokeLedgerRows -Rows @() -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Keine Einträge'
    }

    It 'meldet eine fehlende Aktion' {
        $r = Test-SmokeLedgerRows -Rows @(New-GoodRun | Where-Object Action -ne 'Update') -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Update'
    }

    It 'meldet Delete und Create statt eines Move' {
        $b = 'C:\Shares\freigabe\_smoke\20261022-151644'
        $rows = @(New-GoodRun | Where-Object Action -ne 'Move')
        $rows = @($rows[0..4]) + @((New-Row 6 'Delete' "$b\rauchtest-umbenannt.txt"), (New-Row 7 'Create' "$b\ordner\rauchtest-verschoben.txt")) + @($rows[5])
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Move'
    }

    It 'meldet zusätzliche Einträge' {
        $rows = @(New-GoodRun) + @(New-Row 8 'Update' 'C:\Shares\freigabe\_smoke\20261022-151644\ordner')
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Id 8'
    }

    It 'besteht beim Lauf vom Testserver vor #57 (Ordner-Anlagen NoSubject, Ids in Ingest-Reihenfolge)' {
        $r = Test-SmokeLedgerRows -Rows (New-RealRun) -RunId $script:RunId -LegacyFolderAttribution
        $r.Failures | Should -HaveCount 0
        $r.Passed | Should -BeTrue
        $r.SubjectIds | Should -Be @(42)
    }

    It 'meldet eine falsche Zeitfolge der Dateioperationen' {
        # Update vor Create der Datei
        $rows = New-GoodRun
        $rows[1].Timestamp = $script:T0.AddSeconds(3)
        $rows[2].Timestamp = $script:T0.AddSeconds(2)
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Zeitfolge.*Schritt 2.*Id 2.*Schritt 3.*Id 3'
    }

    It 'meldet eine Ordner-Anlage nach dem Verschieben' {
        $rows = New-RealRun
        $rows[6].Timestamp = $script:T0.AddSeconds(13)
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId -LegacyFolderAttribution
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Zeitfolge.*Id 7.*Id 5'
    }

    It 'akzeptiert gleiche Zeitstempel aufeinanderfolgender Schritte' {
        $rows = New-GoodRun
        $rows[4].Timestamp = $rows[5].Timestamp
        (Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId).Passed | Should -BeTrue
    }

    It 'meldet einen falschen Pfad' {
        $rows = New-GoodRun
        $rows[5].FilePath = 'C:\Shares\freigabe\_smoke\20261022-151644\ordner\anders.txt'
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Schritt 6.*fehlt'
        $r.Failures -join "`n" | Should -Match 'Id 6.*zusätzlich'
    }

    It 'meldet <State> bei einer Dateioperation (<Index>)' -TestCases @(
        @{ State = 'Inferred'; Index = 1 }, @{ State = 'Inferred'; Index = 3 }, @{ State = 'Inferred'; Index = 5 }, @{ State = 'Inferred'; Index = 6 },
        @{ State = 'NoSubject'; Index = 1 }, @{ State = 'NoSubject'; Index = 2 }, @{ State = 'NoSubject'; Index = 5 }
    ) {
        param($State, $Index)
        $rows = New-GoodRun
        $rows[$Index].AttributionState = $State
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match "Id $($Index + 1).*$State"
    }

    It 'nimmt NoSubject-Einträge von der SubjectId-Prüfung aus' {
        $rows = New-GoodRun
        $rows[0].AttributionState = 'NoSubject'; $rows[0].SubjectId = 1; $rows[0].ReservedSubject = 'UNKNOWN'
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId -LegacyFolderAttribution
        $r.Passed | Should -BeTrue
        $r.SubjectIds | Should -Be @(42)
    }

    It 'zählt Inferred-Einträge bei der SubjectId-Prüfung mit' {
        $rows = New-GoodRun
        $rows[4].SubjectId = 43
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'SubjectId'
    }

    It 'meldet nicht eindeutig zugeordnete Einträge mit Id' {
        $rows = New-GoodRun
        $rows[2].AttributionState = 'NoSubject'
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Id 3.*NoSubject'
    }

    It 'meldet nicht eindeutig zugeordnete Ordner-Anlagen' {
        $rows = New-GoodRun
        $rows[4].AttributionState = 'Ambiguous'
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Id 5.*Ambiguous'
    }

    It 'lässt weitere Zuordnungsarten auf Wunsch zu' {
        $rows = New-GoodRun
        $rows[2].AttributionState = 'Reconciled'
        (Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId -AllowedAttribution 'Matched', 'Reconciled').Passed | Should -BeTrue
    }

    It 'meldet reservierte Subjekte (<Reserved>)' -TestCases @(@{ Reserved = 'UNKNOWN' }, @{ Reserved = 'SYSTEM' }) {
        param($Reserved)
        $rows = New-GoodRun
        $rows[1].ReservedSubject = $Reserved
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match "Id 2.*$Reserved"
    }

    It 'meldet mehrere SubjectIds in einem Lauf' {
        $rows = New-GoodRun
        $rows[5].SubjectId = 43
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'SubjectId'
    }

    It 'meldet eine <Action> ohne alten Pfad' -TestCases @(@{ Action = 'Rename'; Index = 3 }, @{ Action = 'Move'; Index = 5 }) {
        param($Action, $Index)
        $rows = New-GoodRun
        $rows[$Index].OldFilePath = $null
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match "Id $($Index + 1) \($Action\): alter Pfad fehlt"
    }

    It 'meldet ein Move mit falschem alten Pfad' {
        $rows = New-GoodRun
        $rows[5].OldFilePath = 'C:\Shares\freigabe\_smoke\20261022-151644\rauchtest.txt'
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Schritt 6'
    }

    It 'meldet Einträge außerhalb des Laufverzeichnisses' {
        $rows = @(New-GoodRun) + @(New-Row 9 'Create' 'C:\Shares\freigabe\_smoke\20261022-999999\x.txt')
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Id 9.*nicht unter'
    }

    It 'meldet einen alten Pfad außerhalb des Laufverzeichnisses' {
        $rows = New-GoodRun
        $rows[5].OldFilePath = 'C:\Shares\freigabe\anderswo\rauchtest-umbenannt.txt'
        $r = Test-SmokeLedgerRows -Rows $rows -RunId $script:RunId
        $r.Passed | Should -BeFalse
        $r.Failures -join "`n" | Should -Match 'Id 6.*alter Pfad liegt nicht unter'
    }
}

Describe 'Invoke-SmokeVerification' {
    BeforeAll {
        Mock Write-Host { }
    }

    It 'liest die Zeilen aus einer sqlcmd-Ausgabedatei' {
        $file = Join-Path $script:TempDir 'ausgabe.txt'
        Set-Content -LiteralPath $file -Encoding UTF8 -Value @(
            'Id|Action|AttributionState|SubjectId|ReservedSubject|FilePath|OldFilePath|Timestamp', '--|-|-|-|-|-|-|-',
            '11|Create|Matched|42||C:\S\_smoke\20261022-151644\rauchtest.txt|NULL|2026-10-22T15:16:47.120',
            '12|Create|NoSubject|1|UNKNOWN|C:\S\_smoke\20261022-151644|NULL|2026-10-22T15:16:44.050',
            '13|Update|Matched|42||C:\S\_smoke\20261022-151644\rauchtest.txt|NULL|2026-10-22T15:16:50.300',
            '14|Rename|Matched|42||C:\S\_smoke\20261022-151644\rauchtest-umbenannt.txt|C:\S\_smoke\20261022-151644\rauchtest.txt|2026-10-22T15:16:53.400',
            '15|Move|Matched|42||C:\S\_smoke\20261022-151644\ordner\rauchtest-verschoben.txt|C:\S\_smoke\20261022-151644\rauchtest-umbenannt.txt|2026-10-22T15:16:56.600',
            '16|Delete|Matched|42||C:\S\_smoke\20261022-151644\ordner\rauchtest-verschoben.txt|NULL|2026-10-22T15:16:59.700',
            '17|Create|NoSubject|1|UNKNOWN|C:\S\_smoke\20261022-151644\ordner|NULL|2026-10-22T15:16:56.550')
        Mock Invoke-LedgerQuery { throw 'keine Datenbankabfrage erwartet' }
        $r = Invoke-SmokeVerification -RunId $script:RunId -InputPath $file -LegacyFolderAttribution
        $r.Passed | Should -BeTrue
    }

    It 'fragt die Datenbank mit der Lauf-Id ab, wenn keine Datei angegeben ist' {
        Mock Invoke-LedgerQuery { New-GoodRun }
        $r = Invoke-SmokeVerification -RunId $script:RunId -ConnectionString 'Server=s;Database=d;Integrated Security=True'
        $r.Passed | Should -BeTrue
        Should -Invoke Invoke-LedgerQuery -Times 1 -Exactly -ParameterFilter {
            $Query -match '20261022-151644' -and $ConnectionString -eq 'Server=s;Database=d;Integrated Security=True'
        }
    }

    It 'verlangt eine Datei oder eine Verbindung' {
        { Invoke-SmokeVerification -RunId $script:RunId } | Should -Throw '*InputPath*'
    }

    It 'meldet das Ergebnis als nicht bestanden' {
        Mock Invoke-LedgerQuery { @() }
        (Invoke-SmokeVerification -RunId $script:RunId -ConnectionString 'Server=s').Passed | Should -BeFalse
    }
}
