<#
.SYNOPSIS
    Setzt die Überwachungseinträge (SACL) der überwachten Freigaben, idempotent und nur ergänzend.

.DESCRIPTION
    Verlangt werden (GPO_AUDIT_CONFIGURATION 2.2, Entscheidung #57 Option C):

    1. Jeder, Erfolg, Ordner/Unterordner/Dateien (OI/CI): Schreiben, Löschen, Unterordner und Dateien löschen,
       Berechtigungen ändern, Besitz übernehmen.
    2. Jeder, Erfolg, nur Ordner/Unterordner (CI): ListDirectory. Das Anlegen eines Ordners öffnet ihn nur mit
       Lesezugriff; erst dieser Eintrag liefert den Benutzer der Ordner-Anlage. Jedes Durchsuchen eines Ordners
       erzeugt dadurch ebenfalls ein Ereignis 4656/4663; der Watcher verwirft diese ungepaarten Lese-Ereignisse.
    3. Nur mit -ReadAuditing (EnableReadAuditing der Freigabe): Jeder, Erfolg, OI/CI: ReadData (ersetzt 2).

    Fehlende Einträge werden ergänzt, vorhandene nie entfernt oder geändert. Vor jeder Änderung wird die bisherige
    SACL als SDDL gesichert. Unterstützt -WhatIf. Als Administrator ausführen (SeSecurityPrivilege).

.PARAMETER Path
    Lokaler Pfad des freigegebenen Ordners (ein oder mehrere), z. B. D:\Freigaben\Projekte.

.PARAMETER ReadAuditing
    Freigabe mit EnableReadAuditing: zusätzlich ReadData auf Dateien überwachen.

.PARAMETER BackupDirectory
    Ablage der SDDL-Sicherungen (Standard: C:\ProgramData\SmbFileAuditMonitor\sacl-backup).

.EXAMPLE
    .\set-share-sacl.ps1 -Path D:\Freigaben\Projekte -WhatIf
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$Path,
    [switch]$ReadAuditing,
    [string]$BackupDirectory
)

Set-StrictMode -Version Latest

$script:EveryoneSid = 'S-1-1-0'
# WriteData 0x2, AppendData 0x4, WriteExtendedAttributes 0x10, DeleteSubdirectoriesAndFiles 0x40,
# WriteAttributes 0x100, Delete 0x10000, ChangePermissions 0x40000, TakeOwnership 0x80000
$script:WriteDeleteMask = 0xD0156
$script:ReadDataMask = 0x1
$script:GenericAll = 0x10000000

function Get-RequiredShareAuditRules {
    [CmdletBinding()]
    param([switch]$ReadAuditing)

    [pscustomobject]@{ Name = 'SchreibenLoeschen'; Mask = $script:WriteDeleteMask; ContainerInherit = $true; ObjectInherit = $true }
    if ($ReadAuditing) {
        [pscustomobject]@{ Name = 'Lesen'; Mask = $script:ReadDataMask; ContainerInherit = $true; ObjectInherit = $true }
    }
    else {
        [pscustomobject]@{ Name = 'OrdnerAuflisten'; Mask = $script:ReadDataMask; ContainerInherit = $true; ObjectInherit = $false }
    }
}

# Ein Eintrag deckt eine Anforderung ab, wenn er für Jeder bei Erfolg gilt, mindestens die verlangten Rechte und
# mindestens die verlangte Vererbung hat und an alle Ebenen weitergegeben wird
function Test-AuditRuleCovers {
    param($Rule, $Required)
    if (-not $Rule.Success -or $Rule.Sid -ne $script:EveryoneSid -or $Rule.NoPropagateInherit -or $Rule.InheritOnly) { return $false }
    $mask = if (([long]$Rule.Mask -band $script:GenericAll) -ne 0) { [long]::MaxValue } else { [long]$Rule.Mask }
    if (($mask -band [long]$Required.Mask) -ne [long]$Required.Mask) { return $false }
    if ($Required.ContainerInherit -and -not $Rule.ContainerInherit) { return $false }
    if ($Required.ObjectInherit -and -not $Rule.ObjectInherit) { return $false }
    return $true
}

function Get-MissingShareAuditRules {
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]]$Existing, [object[]]$Required)

    foreach ($req in $Required) {
        $covered = $false
        foreach ($rule in $Existing) {
            if (Test-AuditRuleCovers -Rule $rule -Required $req) { $covered = $true; break }
        }
        if (-not $covered) { $req }
    }
}

# Windows: vorhandene Erfolgseinträge als reine Daten (SID statt Name, damit sprachunabhängig)
function ConvertFrom-FileSystemAuditRule {
    param($Rule)
    $sid = try { $Rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $Rule.IdentityReference.Value }
    [pscustomobject]@{
        Sid                = $sid
        Mask               = [long][int]$Rule.FileSystemRights
        Success            = (($Rule.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success) -ne 0)
        ContainerInherit   = (($Rule.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ContainerInherit) -ne 0)
        ObjectInherit      = (($Rule.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -ne 0)
        NoPropagateInherit = (($Rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::NoPropagateInherit) -ne 0)
        InheritOnly        = (($Rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)
    }
}

function New-FileSystemAuditRule {
    param($Required)
    $everyone = New-Object System.Security.Principal.SecurityIdentifier($script:EveryoneSid)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
    if ($Required.ObjectInherit) { $inherit = $inherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit }
    New-Object System.Security.AccessControl.FileSystemAuditRule($everyone,
        [System.Security.AccessControl.FileSystemRights][int]$Required.Mask, $inherit,
        [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AuditFlags]::Success)
}

function Set-ShareAuditRules {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$LiteralPath, [switch]$ReadAuditing, [string]$BackupDirectory)

    if (-not (Test-Path -LiteralPath $LiteralPath -PathType Container)) { throw "Ordner nicht gefunden: $LiteralPath" }
    $acl = Get-Acl -LiteralPath $LiteralPath -Audit
    $existing = @($acl.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        ForEach-Object { ConvertFrom-FileSystemAuditRule $_ })
    $missing = @(Get-MissingShareAuditRules -Existing $existing -Required (Get-RequiredShareAuditRules -ReadAuditing:$ReadAuditing))
    if ($missing.Count -eq 0) {
        Write-Host "[sacl] $LiteralPath : SACL vollständig, keine Änderung."
        return
    }
    $names = ($missing | ForEach-Object Name) -join ', '
    if (-not $PSCmdlet.ShouldProcess($LiteralPath, "SACL ergänzen: $names")) { return }

    if (-not (Test-Path -LiteralPath $BackupDirectory)) { New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null }
    $backup = Join-Path $BackupDirectory ('sacl-' + (($LiteralPath -replace '[:\\/]+', '_').Trim('_')) + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.sddl')
    Set-Content -LiteralPath $backup -Value $acl.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Audit) -Encoding ASCII

    foreach ($req in $missing) { $acl.AddAuditRule((New-FileSystemAuditRule $req)) }
    Set-Acl -LiteralPath $LiteralPath -AclObject $acl

    $after = @((Get-Acl -LiteralPath $LiteralPath -Audit).GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        ForEach-Object { ConvertFrom-FileSystemAuditRule $_ })
    $still = @(Get-MissingShareAuditRules -Existing $after -Required (Get-RequiredShareAuditRules -ReadAuditing:$ReadAuditing))
    if ($still.Count -gt 0) { throw "SACL von $LiteralPath nach dem Setzen unvollständig: $(($still | ForEach-Object Name) -join ', ')" }
    Write-Host "[sacl] $LiteralPath : ergänzt ($names); Sicherung $backup"
}

# Beim Dot-Sourcing (Pester) nur die Funktionen laden
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $ErrorActionPreference = 'Stop'
    if (-not $Path) { throw 'Parameter -Path fehlt (lokaler Pfad des freigegebenen Ordners).' }
    if (-not $BackupDirectory) { $BackupDirectory = Join-Path $env:ProgramData 'SmbFileAuditMonitor\sacl-backup' }
    foreach ($p in $Path) { Set-ShareAuditRules -LiteralPath $p -ReadAuditing:$ReadAuditing -BackupDirectory $BackupDirectory }
}
catch {
    Write-Host "[sacl] FEHLER: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
