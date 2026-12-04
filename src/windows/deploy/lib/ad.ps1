# AD-Schritte von install-all.ps1: gMSAs der Dienste, SPN der Web-App, Benutzerrechte auf Domänencontrollern.
# Keine Domänen-, Host- oder SID-Werte im Code; alles kommt aus dem Manifest bzw. zur Laufzeit aus dem AD.
# Wird von install-all.ps1 per Dot-Sourcing geladen; die Pester-Tests mocken die AD-Cmdlets.

#Requires -Version 5.1
Set-StrictMode -Version Latest

# Bekannte GUID der Default Domain Controllers Policy (in jeder Domäne gleich)
$script:DefaultDcPolicyGuid = '{6AC1786C-016F-11D2-945F-00C04fB984F9}'

function Get-GmsaLogonName {
    <# Anmeldename des gMSA für Dienste, IIS und SQL-Logins: NETBIOS\name$ #>
    param([Parameter(Mandatory = $true)][string]$NetBiosDomain, [Parameter(Mandatory = $true)][string]$Name)
    if ($Name -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,14}$') {
        throw "Ungültiger gMSA-Name '$Name' (höchstens 15 Zeichen, Buchstaben, Ziffern, Bindestrich; ohne `$)."
    }
    return "$NetBiosDomain\$Name`$"
}

function Assert-KdsRootKey {
    <#
        gMSAs brauchen einen wirksamen KDS-Stammschlüssel. Der Installer legt ihn nicht an: In Produktion
        Add-KdsRootKey -EffectiveImmediately und 10 Stunden Replikation abwarten (nur in einer Testumgebung mit einem
        einzigen DC darf die Wirksamkeit zurückdatiert werden).
    #>
    $keys = @(Get-KdsRootKey)
    $keys = @($keys | Where-Object { $null -ne $_ })
    if ($keys.Count -eq 0) {
        throw 'Kein KDS-Stammschlüssel vorhanden. Einmalig je Domäne als Domänen-Admin: Add-KdsRootKey -EffectiveImmediately, danach 10 Stunden warten (Replikation), dann erneut ausführen.'
    }
    $effective = @($keys | Where-Object { $_.EffectiveTime -le (Get-Date) })
    if ($effective.Count -eq 0) {
        $next = ($keys | Sort-Object EffectiveTime | Select-Object -First 1).EffectiveTime
        throw "Der KDS-Stammschlüssel ist erst ab $next wirksam. Danach erneut ausführen."
    }
}

function Set-GmsaAccount {
    <#
        Legt das gMSA an (nur AES, Passwortwechsel alle 30 Tage) mit genau diesem Host als einzigem Abrufberechtigten
        (Computerkonto direkt, kein Gruppenwechsel, kein Ticket-Neuladen). Darf ein anderer Host das gMSA bereits abrufen,
        bricht die Funktion ab: Jeder Host hat sein eigenes gMSA. Liefert $true bei einer Änderung.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$DnsDomain,
        [Parameter(Mandatory = $true)][string]$ComputerName,
        [string]$Description = 'SmbFileAuditMonitor'
    )
    $computer = Get-ADComputer -Identity $ComputerName
    if (-not $computer) { throw "Computerkonto $ComputerName nicht gefunden." }
    $existing = Get-ADServiceAccount -Filter "SamAccountName -eq '$Name`$'" -Properties PrincipalsAllowedToRetrieveManagedPassword
    if (-not $existing) {
        New-ADServiceAccount -Name $Name -DNSHostName "$Name.$DnsDomain" -PrincipalsAllowedToRetrieveManagedPassword @($computer.DistinguishedName) `
            -KerberosEncryptionType @('AES128', 'AES256') -ManagedPasswordIntervalInDays 30 -Description $Description
        return $true
    }
    $allowed = @($existing.PrincipalsAllowedToRetrieveManagedPassword | Where-Object { $_ })
    $others = @($allowed | Where-Object { $_ -ne $computer.DistinguishedName })
    if ($others.Count -gt 0) {
        # Je Host ein eigenes gMSA: ein von mehreren Hosts abrufbares Konto hebt die Trennung der Server auf
        throw "gMSA $Name darf bereits von anderen Konten abgerufen werden ($($others -join '; ')). Je Host ein eigenes gMSA im Manifest eintragen."
    }
    if ($allowed -contains $computer.DistinguishedName) { return $false }
    Set-ADServiceAccount -Identity "$Name`$" -PrincipalsAllowedToRetrieveManagedPassword @($computer.DistinguishedName)
    return $true
}

function Remove-GmsaHost {
    <# Entfernt den Rechner aus den Abrufberechtigten des gMSA (Deinstallation); das gMSA selbst bleibt. #>
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$ComputerName)
    $computer = Get-ADComputer -Identity $ComputerName
    $existing = Get-ADServiceAccount -Filter "SamAccountName -eq '$Name`$'" -Properties PrincipalsAllowedToRetrieveManagedPassword
    if (-not $existing -or -not $computer) { return $false }
    $allowed = @($existing.PrincipalsAllowedToRetrieveManagedPassword | Where-Object { $_ })
    if ($allowed -notcontains $computer.DistinguishedName) { return $false }
    $rest = @($allowed | Where-Object { $_ -ne $computer.DistinguishedName })
    if ($rest.Count -eq 0) { Set-ADServiceAccount -Identity "$Name`$" -PrincipalsAllowedToRetrieveManagedPassword $null }
    else { Set-ADServiceAccount -Identity "$Name`$" -PrincipalsAllowedToRetrieveManagedPassword $rest }
    return $true
}

function Install-GmsaOnHost {
    <# Macht das gMSA auf diesem Host nutzbar (Install-ADServiceAccount); $true bei einer Änderung. #>
    param([Parameter(Mandatory = $true)][string]$Name)
    if (Test-ADServiceAccount -Identity $Name) { return $false }
    Install-ADServiceAccount -Identity $Name
    if (-not (Test-ADServiceAccount -Identity $Name)) {
        throw "gMSA $Name ist auf diesem Host nicht nutzbar (Test-ADServiceAccount). Abrufberechtigung und KDS-Stammschlüssel prüfen."
    }
    return $true
}

function Get-AccountSid {
    param([Parameter(Mandatory = $true)][string]$Account)
    return (New-Object System.Security.Principal.NTAccount $Account).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

function Set-ServicePrincipalName {
    <# Registriert einen SPN am Konto (setspn -S prüft forstweit auf Duplikate); $true bei einer Änderung. #>
    param([Parameter(Mandatory = $true)][string]$Spn, [Parameter(Mandatory = $true)][string]$Account)
    $out = (& setspn.exe -S $Spn $Account 2>&1) -join ' '
    if ($out -match 'Updated object') { return $true }
    if ($out -match 'Duplicate SPN found') {
        $listed = (& setspn.exe -L $Account 2>&1) -join ' '
        if ($listed -match [regex]::Escape($Spn)) { return $false }
        throw "SPN $Spn ist bereits einem anderen Konto zugeordnet: $out"
    }
    if ($LASTEXITCODE -ne 0) { throw "setspn -S $Spn fehlgeschlagen: $out" }
    return $false
}

function Remove-ServicePrincipalName {
    param([Parameter(Mandatory = $true)][string]$Spn, [Parameter(Mandatory = $true)][string]$Account)
    $listed = (& setspn.exe -L $Account 2>&1) -join ' '
    if ($listed -notmatch [regex]::Escape($Spn)) { return $false }
    $out = (& setspn.exe -D $Spn $Account 2>&1) -join ' '
    if ($LASTEXITCODE -ne 0) { throw "setspn -D $Spn fehlgeschlagen: $out" }
    return $true
}

# ----------------------------------------------------------------------------
# Benutzerrechte auf Domänencontrollern: Die Default Domain Controllers Policy legt sie fest; eine lokale Vergabe
# würde beim nächsten Richtlinienabgleich überschrieben. Der Installer ergänzt bzw. entfernt die SID des gMSA in der
# GptTmpl.inf der Richtlinie und erhöht die Versionsnummer (GPT.INI und AD), danach gpupdate.
# ----------------------------------------------------------------------------

function Set-InfPrivilegeSid {
    <# Reine Textfunktion: ergänzt/entfernt *SID in der Zeile <Right> des Abschnitts [Privilege Rights]. #>
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Lines,
        [Parameter(Mandatory = $true)][string]$Right,
        [Parameter(Mandatory = $true)][string]$Sid,
        [Parameter(Mandatory = $true)][bool]$Present
    )
    $out = New-Object System.Collections.Generic.List[string]
    $inSection = $false; $found = $false; $changed = $false; $sectionSeen = $false
    $token = "*$Sid"
    # Legt die Richtlinie ein Recht nicht fest, bleibt es unverändert: Eine neue Zeile würde das Recht auf allen DCs
    # auf genau dieses Konto beschränken (lokale Vergabe wirkt dann; install-service.ps1 übernimmt sie).
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        $line = $Lines[$i]
        if ($line -match '^\s*\[(.+)\]\s*$') {
            $inSection = ($Matches[1] -eq 'Privilege Rights')
            if ($inSection) { $sectionSeen = $true }
            $out.Add($line); continue
        }
        if ($inSection -and $line -match ('^\s*' + [regex]::Escape($Right) + '\s*=\s*(.*)$')) {
            $found = $true
            $members = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $has = $members -contains $token
            if ($Present -and -not $has) { $members = @($members) + $token; $changed = $true }
            if (-not $Present -and $has) { $members = @($members | Where-Object { $_ -ne $token }); $changed = $true }
            if ($changed) { $out.Add("$Right = " + ($members -join ',')) } else { $out.Add($line) }
            continue
        }
        $out.Add($line)
    }
    return [pscustomobject]@{ Lines = $out.ToArray(); Changed = $changed; Defined = $found }
}

function Step-GptIniVersion {
    <# Erhöht die Computer-Version (untere 16 Bit) in GPT.INI. #>
    param([Parameter(Mandatory = $true)][string]$Text)
    if ($Text -notmatch '(?m)^\s*Version\s*=\s*(\d+)\s*$') { throw 'GPT.INI enthält keine Versionszeile.' }
    $old = [int64]$Matches[1]
    $user = $old -band 0xFFFF0000
    $machine = (($old -band 0xFFFF) + 1) -band 0xFFFF
    $new = $user -bor $machine
    $text = [regex]::Replace($Text, '(?m)^(\s*Version\s*=\s*)\d+', ('${1}' + $new))
    return [pscustomobject]@{ Text = $text; Version = $new }
}

function Test-DomainControllerHost {
    return ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -ge 4)
}

function Set-DcPolicyUserRights {
    <#
        Ergänzt bzw. entfernt die SID in den Benutzerrechten der Default Domain Controllers Policy. Sichert die Dateien
        vorher nach -BackupDirectory. Liefert $true bei einer Änderung.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$DnsDomain,
        [Parameter(Mandatory = $true)][string]$Sid,
        [Parameter(Mandatory = $true)][string[]]$Rights,
        [Parameter(Mandatory = $true)][bool]$Present,
        [Parameter(Mandatory = $true)][string]$BackupDirectory
    )
    $policyRoot = "\\$DnsDomain\SYSVOL\$DnsDomain\Policies\$($script:DefaultDcPolicyGuid)"
    $inf = Join-Path $policyRoot 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
    $ini = Join-Path $policyRoot 'GPT.INI'
    if (-not (Test-Path -LiteralPath $inf)) { throw "Richtliniendatei nicht gefunden: $inf" }
    $lines = [System.IO.File]::ReadAllLines($inf, [System.Text.Encoding]::Unicode)
    $changed = $false
    foreach ($r in $Rights) {
        $res = Set-InfPrivilegeSid -Lines $lines -Right $r -Sid $Sid -Present $Present
        if ($res.Changed) { $lines = $res.Lines; $changed = $true }
    }
    if (-not $changed) { return $false }
    if (-not (Test-Path -LiteralPath $BackupDirectory)) { New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null }
    $stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    Copy-Item -LiteralPath $inf -Destination (Join-Path $BackupDirectory "GptTmpl.inf.$stamp") -Force
    Copy-Item -LiteralPath $ini -Destination (Join-Path $BackupDirectory "GPT.INI.$stamp") -Force
    [System.IO.File]::WriteAllLines($inf, $lines, [System.Text.Encoding]::Unicode)
    $step = Step-GptIniVersion -Text ([System.IO.File]::ReadAllText($ini))
    [System.IO.File]::WriteAllText($ini, $step.Text, [System.Text.Encoding]::ASCII)
    $gpo = Get-ADObject -LDAPFilter "(&(objectClass=groupPolicyContainer)(cn=$($script:DefaultDcPolicyGuid)))" -Properties versionNumber
    Set-ADObject -Identity $gpo.DistinguishedName -Replace @{ versionNumber = [int]$step.Version }
    $null = & gpupdate.exe /target:computer /force 2>&1
    return $true
}

function Get-DcPolicyUndefinedRights {
    <# Rechte, die die Default Domain Controllers Policy NICHT festlegt (dort wirkt die lokale Vergabe). #>
    param([Parameter(Mandatory = $true)][string]$DnsDomain, [Parameter(Mandatory = $true)][string[]]$Rights)
    $inf = "\\$DnsDomain\SYSVOL\$DnsDomain\Policies\$($script:DefaultDcPolicyGuid)\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    $lines = [System.IO.File]::ReadAllLines($inf, [System.Text.Encoding]::Unicode)
    return @($Rights | Where-Object { -not (Set-InfPrivilegeSid -Lines $lines -Right $_ -Sid 'S-1-0-0' -Present $true).Defined })
}

function Resolve-NameToSid {
    param([Parameter(Mandatory = $true)][string]$Name)
    try { return (New-Object System.Security.Principal.NTAccount $Name).Translate([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return $null }
}

function Export-LocalUserRights {
    $file = Join-Path $env:TEMP ('sfam-ur-' + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        & secedit.exe /export /areas USER_RIGHTS /cfg $file /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /export fehlgeschlagen (Exitcode $LASTEXITCODE)." }
        return [string[]](Get-Content -LiteralPath $file -Encoding Unicode)
    }
    finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
}

function Import-LocalUserRights {
    param([Parameter(Mandatory = $true)][string]$InfContent)
    $base = Join-Path $env:TEMP ('sfam-ur-' + [guid]::NewGuid().ToString('N'))
    try {
        Set-Content -LiteralPath "$base.inf" -Value $InfContent -Encoding Unicode
        & secedit.exe /configure /db "$base.sdb" /cfg "$base.inf" /areas USER_RIGHTS /quiet | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit /configure fehlgeschlagen (Exitcode $LASTEXITCODE)." }
    }
    finally { foreach ($ext in '.inf', '.sdb', '.jfm') { Remove-Item -LiteralPath "$base$ext" -Force -ErrorAction SilentlyContinue } }
}

function Grant-LocalUserRight {
    <# Vergibt ein Benutzerrecht in der lokalen Richtlinie; vorhandene Einträge bleiben. $true bei Änderung. #>
    param([Parameter(Mandatory = $true)][string]$Right, [Parameter(Mandatory = $true)][string]$Sid)
    $current = @()
    foreach ($line in (Export-LocalUserRights)) {
        if ($line -match "^\s*$([regex]::Escape($Right))\s*=\s*(.*)$") {
            $current = @($Matches[1].Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object {
                    if ($_.StartsWith('*')) { $_.TrimStart('*') } else { $s = Resolve-NameToSid -Name $_; if ($s) { $s } else { $_ } }
                })
        }
    }
    if ($current -contains $Sid) { return $false }
    $list = (@($current) + $Sid | ForEach-Object { if ($_ -match '^S-1-') { "*$_" } else { $_ } }) -join ','
    Import-LocalUserRights -InfContent (@('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Privilege Rights]', "$Right = $list") -join "`r`n")
    return $true
}

function Test-DcPolicyUserRights {
    <# Prüft, ob die SID in allen Rechten der Default Domain Controllers Policy steht. #>
    param([Parameter(Mandatory = $true)][string]$DnsDomain, [Parameter(Mandatory = $true)][string]$Sid, [Parameter(Mandatory = $true)][string[]]$Rights)
    $inf = "\\$DnsDomain\SYSVOL\$DnsDomain\Policies\$($script:DefaultDcPolicyGuid)\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    $lines = [System.IO.File]::ReadAllLines($inf, [System.Text.Encoding]::Unicode)
    foreach ($r in $Rights) { if ((Set-InfPrivilegeSid -Lines $lines -Right $r -Sid $Sid -Present $true).Changed) { return $false } }
    return $true
}
