# Dateiserver-Schritte von install-all.ps1: erweiterte Überwachungsrichtlinie (Dateisystem, Handleänderung, optional
# Dateifreigabe), Größe des Security-Logs und SACL der überwachten Freigaben. Sprachunabhängig (GUIDs, SIDs, Zahlen).
# Wird von install-all.ps1 per Dot-Sourcing geladen.

#Requires -Version 5.1
Set-StrictMode -Version Latest

# Unterkategorien der erweiterten Überwachungsrichtlinie (GUIDs sind in allen Sprachen gleich)
$script:AuditSubcategory = @{
    FileSystem         = '{0CCE921D-69AE-11D9-BED3-505054503030}'
    HandleManipulation = '{0CCE9223-69AE-11D9-BED3-505054503030}'
    FileShare          = '{0CCE9224-69AE-11D9-BED3-505054503030}'
}
$script:MinSecurityLogBytes = 1073741824

function Get-RequiredSaclRules {
    <#
        SACL-Einträge, die jede überwachte Freigabe tragen muss. Erster Eintrag entspricht
        SaclRequirements.WriteAndDeleteMask (Jeder, Erfolg, OI+CI): WriteData 0x2, AppendData 0x4, WriteEA 0x10,
        DeleteChild 0x40, WriteAttributes 0x100, Delete 0x10000, WriteDAC 0x40000, WriteOwner 0x80000.
        Zweiter Eintrag (#57): Jeder, Erfolg, nur Ordner (CI): ListDirectory; das Anlegen eines Ordners öffnet ihn nur mit
        Lesezugriff, das dabei geschriebene 4656 ist der einzige Benutzernachweis (entspricht set-share-sacl.ps1).
    #>
    return @(
        [pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 0x000D0156; Success = $true; ObjectInherit = $true; ContainerInherit = $true; InheritOnly = $false }
        [pscustomobject]@{ Sid = 'S-1-1-0'; Mask = 0x00000001; Success = $true; ObjectInherit = $false; ContainerInherit = $true; InheritOnly = $false }
    )
}

function Test-SaclRuleCovered {
    <# Deckt die Menge vorhandener Regeln (gleicher Prinzipal, Erfolg, nicht nur vererbend, gleiche Vererbung) die verlangte Regel ab? #>
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Existing, [Parameter(Mandatory = $true)]$Required)
    $mask = 0
    foreach ($e in $Existing) {
        if ($e.Sid -ne $Required.Sid -or -not $e.Success -or $e.InheritOnly) { continue }
        if ($Required.ObjectInherit -and -not $e.ObjectInherit) { continue }
        if ($Required.ContainerInherit -and -not $e.ContainerInherit) { continue }
        $mask = $mask -bor [int]$e.Mask
    }
    return (($mask -band $Required.Mask) -eq $Required.Mask)
}

function ConvertFrom-AuditpolBackup {
    <# Liest die CSV von auditpol /backup: GUID der Unterkategorie -> numerischer Wert (0 keine, 1 Erfolg, 2 Fehler, 3 beides). #>
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Lines)
    $result = @{}
    foreach ($row in ($Lines | ConvertFrom-Csv)) {
        $guid = [string]$row.'Subcategory GUID'
        $value = [string]$row.'Setting Value'
        if ($guid -match '^\{[0-9A-Fa-f-]{36}\}$' -and $value -match '^\d+$') { $result[$guid.ToUpperInvariant()] = [int]$value }
    }
    return $result
}

function Test-AuditSuccessEnabled {
    param([Parameter(Mandatory = $true)][int]$Value)
    return (($Value -band 1) -eq 1)
}

function Get-AuditPolicyValues {
    $file = Join-Path ([System.IO.Path]::GetTempPath()) ('sfam-auditpol-' + [guid]::NewGuid().ToString('N') + '.csv')
    try {
        $null = & auditpol.exe /backup "/file:$file" 2>&1
        if ($LASTEXITCODE -ne 0) { throw "auditpol /backup fehlgeschlagen (Exitcode $LASTEXITCODE)." }
        return ConvertFrom-AuditpolBackup -Lines (Get-Content -LiteralPath $file)
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}

function Set-FileServerAuditPolicy {
    <#
        Erfolgsüberwachung für Dateisystem und Handleänderung (4656/4658/4660/4663), optional Dateifreigabe; erzwingt
        die Auswertung der Unterkategorien (SCENoApplyLegacyAuditPolicy) und hebt das Security-Log auf mindestens 1 GB an.
        Liefert die Liste der Änderungen.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([bool]$EnableFileShareAuditing = $false)
    $changes = New-Object System.Collections.Generic.List[string]
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $current = (Get-ItemProperty -Path $lsa -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue)
    if (-not $current -or $current.SCENoApplyLegacyAuditPolicy -ne 1) {
        if ($PSCmdlet.ShouldProcess('SCENoApplyLegacyAuditPolicy', 'auf 1 setzen')) {
            Set-ItemProperty -Path $lsa -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
        }
        $changes.Add('SCENoApplyLegacyAuditPolicy = 1')
    }
    $wanted = @($script:AuditSubcategory.FileSystem, $script:AuditSubcategory.HandleManipulation)
    if ($EnableFileShareAuditing) { $wanted += $script:AuditSubcategory.FileShare }
    $values = Get-AuditPolicyValues
    foreach ($guid in $wanted) {
        $v = if ($values.ContainsKey($guid)) { $values[$guid] } else { 0 }
        if (-not (Test-AuditSuccessEnabled -Value $v)) {
            if ($PSCmdlet.ShouldProcess($guid, 'Erfolgsüberwachung aktivieren')) {
                $null = & auditpol.exe /set "/subcategory:$guid" /success:enable 2>&1
                if ($LASTEXITCODE -ne 0) { throw "auditpol /set $guid fehlgeschlagen (Exitcode $LASTEXITCODE)." }
            }
            $changes.Add("Überwachung $guid Erfolg aktiviert")
        }
    }
    $log = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration 'Security'
    try {
        if ($log.MaximumSizeInBytes -lt $script:MinSecurityLogBytes) {
            if ($PSCmdlet.ShouldProcess('Security-Log', 'auf 1 GB vergrößern')) {
                $log.MaximumSizeInBytes = $script:MinSecurityLogBytes
                $log.SaveChanges()
            }
            $changes.Add('Security-Log auf 1 GB vergrößert')
        }
    }
    finally { $log.Dispose() }
    return , $changes.ToArray()
}

function Get-SaclRules {
    param([Parameter(Mandatory = $true)][string]$Path)
    $acl = Get-Acl -LiteralPath $Path -Audit
    $rules = @()
    foreach ($r in $acl.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $rules += [pscustomobject]@{
            Sid              = $r.IdentityReference.Value
            Mask             = [int]$r.FileSystemRights
            Success          = (($r.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success) -ne 0)
            ObjectInherit    = (($r.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -ne 0)
            ContainerInherit = (($r.InheritanceFlags -band [System.Security.AccessControl.InheritanceFlags]::ContainerInherit) -ne 0)
            InheritOnly      = (($r.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)
        }
    }
    return , $rules
}

function Set-ShareSacl {
    <# Ergänzt fehlende SACL-Einträge am lokalen Pfad der Freigabe (vorhandene bleiben). Liefert $true bei einer Änderung. #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory = $true)][string]$Path)
    $existing = Get-SaclRules -Path $Path
    $missing = @(Get-RequiredSaclRules | Where-Object { -not (Test-SaclRuleCovered -Existing $existing -Required $_) })
    if ($missing.Count -eq 0) { return $false }
    if (-not $PSCmdlet.ShouldProcess($Path, 'SACL ergänzen')) { return $true }
    $acl = Get-Acl -LiteralPath $Path -Audit
    foreach ($m in $missing) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::None
        if ($m.ObjectInherit) { $inherit = $inherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit }
        if ($m.ContainerInherit) { $inherit = $inherit -bor [System.Security.AccessControl.InheritanceFlags]::ContainerInherit }
        $prop = if ($m.InheritOnly) { [System.Security.AccessControl.PropagationFlags]::InheritOnly } else { [System.Security.AccessControl.PropagationFlags]::None }
        $rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
            (New-Object System.Security.Principal.SecurityIdentifier $m.Sid), [System.Security.AccessControl.FileSystemRights]$m.Mask,
            $inherit, $prop, [System.Security.AccessControl.AuditFlags]::Success)
        $acl.AddAuditRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    $after = Get-SaclRules -Path $Path
    foreach ($m in (Get-RequiredSaclRules)) {
        if (-not (Test-SaclRuleCovered -Existing $after -Required $m)) { throw "SACL an $Path konnte nicht bestätigt werden." }
    }
    return $true
}

function Resolve-MonitoredShares {
    <# Löst die Freigabenamen des Manifests auf diesem Server auf (UNC mit NetBIOS-Rechnernamen, lokaler Pfad). #>
    param([Parameter(Mandatory = $true)][string]$ComputerName, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$ShareNames)
    $result = @()
    foreach ($name in $ShareNames) {
        $share = Get-SmbShare -Name $name -ErrorAction SilentlyContinue
        if (-not $share) { throw "Freigabe '$name' existiert auf $ComputerName nicht." }
        if (-not (Test-Path -LiteralPath $share.Path -PathType Container)) { throw "Pfad der Freigabe '$name' fehlt: $($share.Path)" }
        $result += [pscustomobject]@{ Name = $name; UncPath = "\\$($ComputerName.ToUpperInvariant())\$name"; LocalPath = $share.Path }
    }
    return , $result
}
