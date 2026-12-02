<#
.SYNOPSIS
    Rauchtest des Watchers: erzeugt Dateioperationen auf der überwachten Freigabe.

.DESCRIPTION
    Legt unter <Freigabe>\_smoke\<Lauf-Id> eine Datei an, ändert sie, benennt sie um, verschiebt sie in einen
    Unterordner und löscht sie. Gibt die Lauf-Id und die im Ledger erwarteten Aktionen aus; die Prüfung übernimmt
    verify-smoke-test.ps1 mit derselben Lauf-Id.

    Als normaler Domänenbenutzer über die Freigabe (UNC-Pfad) ausführen, nicht als Dienstkonto oder
    Administrator, damit die Zuordnung zum AD-Benutzer geprüft werden kann. Der Benutzername wird nicht ausgegeben;
    im Ledger steht nur die SubjectId.

    Erwartete Einträge im Ledger, nach Ereigniszeit: Create Laufordner, Create, Update, Rename, Create ordner, Move
    mit altem Pfad, Delete. Alle Dateioperationen sind Matched; Ordner-Anlagen Inferred oder NoSubject, weil das
    Security-Log für das Anlegen eines Ordners bei der vorgesehenen SACL kein Ereignis schreibt (#57).

.PARAMETER SharePath
    UNC-Pfad der überwachten Freigabe, z. B. \\DATEISERVER\freigabe.

.PARAMETER PauseSeconds
    Wartezeit zwischen den Operationen (Standard 3 s, größer als das Coalescing-Fenster von 750 ms).

.PARAMETER RunId
    Lauf-Id (yyyyMMdd-HHmmss). Standard: aktuelle Zeit in UTC.

.EXAMPLE
    .\smoke-test.ps1 -SharePath \\DATEISERVER\freigabe
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$SharePath,
    [ValidateRange(1, 60)][int]$PauseSeconds = 3,
    [string]$RunId
)

Set-StrictMode -Version Latest

$script:RunIdPattern = '^\d{8}-\d{6}$'

function New-SmokeRunId {
    param([Parameter(Mandatory = $true)][datetime]$Now)
    return $Now.ToUniversalTime().ToString('yyyyMMdd-HHmmss', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-SmokePaths {
    # Pfade bewusst mit '\' zusammengesetzt: UNC-Pfade, unabhängig von der Plattform des Testlaufs
    param([AllowEmptyString()][string]$SharePath, [Parameter(Mandatory = $true)][string]$RunId)
    if ([string]::IsNullOrEmpty($SharePath) -or $SharePath -notmatch '^\\\\[^\\]+\\[^\\]+') {
        throw "SharePath '$SharePath' ist kein UNC-Pfad (\\server\freigabe)."
    }
    if ($RunId -notmatch $script:RunIdPattern) { throw "Lauf-Id '$RunId' hat nicht die Form yyyyMMdd-HHmmss." }
    $base = $SharePath.TrimEnd('\') + '\_smoke\' + $RunId
    $folder = $base + '\ordner'
    return [pscustomobject]@{
        Base    = $base
        File    = $base + '\rauchtest.txt'
        Renamed = $base + '\rauchtest-umbenannt.txt'
        Folder  = $folder
        Moved   = $folder + '\rauchtest-verschoben.txt'
    }
}

function Invoke-SmokeTest {
    param(
        [Parameter(Mandatory = $true)][string]$SharePath,
        [Parameter(Mandatory = $true)][string]$RunId,
        [Parameter(Mandatory = $true)][int]$PauseSeconds
    )
    $p = Get-SmokePaths -SharePath $SharePath -RunId $RunId
    if (Test-Path -LiteralPath $p.Base) { throw "Laufverzeichnis '$($p.Base)' existiert bereits." }

    Write-Host "Lauf-Id: $RunId"
    Write-Host "Basis:   $($p.Base)"

    New-Item -ItemType Directory -Path $p.Base -Force | Out-Null
    Start-Sleep -Seconds $PauseSeconds

    Set-Content -LiteralPath $p.File -Value 'Rauchtest Erstellen' -Encoding UTF8
    Write-Host '1. Erstellt'
    Start-Sleep -Seconds $PauseSeconds

    Add-Content -LiteralPath $p.File -Value 'Rauchtest Ändern' -Encoding UTF8
    Write-Host '2. Geändert'
    Start-Sleep -Seconds $PauseSeconds

    Rename-Item -LiteralPath $p.File -NewName (Split-Path -Leaf $p.Renamed)
    Write-Host '3. Umbenannt'
    Start-Sleep -Seconds $PauseSeconds

    New-Item -ItemType Directory -Path $p.Folder -Force | Out-Null
    Move-Item -LiteralPath $p.Renamed -Destination $p.Moved
    Write-Host '4. Verschoben'
    Start-Sleep -Seconds $PauseSeconds

    Remove-Item -LiteralPath $p.Moved
    Write-Host '5. Gelöscht'

    $expected = @('Create', 'Create', 'Update', 'Rename', 'Create', 'Move', 'Delete')
    Write-Host ''
    Write-Host ("Erwartet im Ledger (Pfad enthält _smoke\{0}), nach Ereigniszeit:" -f $RunId)
    Write-Host '  1. Create Laufordner (Inferred oder NoSubject)'
    Write-Host '  2. Create rauchtest.txt'
    Write-Host '  3. Update rauchtest.txt'
    Write-Host '  4. Rename rauchtest-umbenannt.txt (alter Pfad rauchtest.txt)'
    Write-Host '  5. Create ordner (Inferred oder NoSubject)'
    Write-Host '  6. Move ordner\rauchtest-verschoben.txt (alter Pfad rauchtest-umbenannt.txt)'
    Write-Host '  7. Delete ordner\rauchtest-verschoben.txt'
    Write-Host '  Dateioperationen Matched; Ordner-Anlagen ohne eigenes Security-Ereignis (#57).'
    Write-Host 'Benutzer: im Ledger nur als SubjectId (keine Klaridentität).'
    Write-Host ("Prüfen: .\verify-smoke-test.ps1 -RunId {0} ..." -f $RunId)

    return [pscustomobject]@{ RunId = $RunId; BasePath = $p.Base; ExpectedActions = $expected }
}

# Beim Dot-Sourcing (Pester) nur die Funktionen laden
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $ErrorActionPreference = 'Stop'
    if (-not $SharePath) { throw 'Parameter -SharePath fehlt (UNC-Pfad der überwachten Freigabe).' }
    if (-not $RunId) { $RunId = New-SmokeRunId -Now (Get-Date) }
    Invoke-SmokeTest -SharePath $SharePath -RunId $RunId -PauseSeconds $PauseSeconds
}
catch {
    Write-Host "[smoke-test] FEHLER: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
