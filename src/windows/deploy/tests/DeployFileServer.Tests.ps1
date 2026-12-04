# Pester-5-Tests: Dateiserver-Schritte des Gesamtinstallers (lib/fileserver.ps1): Überwachungsrichtlinie und SACL.

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'lib' 'fileserver.ps1')

    function New-Rule([string]$Sid = 'S-1-1-0', [int]$Mask = 0x000D0156, [string]$Flags = 'Success', [bool]$Oi = $true, [bool]$Ci = $true, [bool]$InheritOnly = $false) {
        [pscustomobject]@{ Sid = $Sid; Mask = $Mask; Success = ($Flags -match 'Success'); ObjectInherit = $Oi; ContainerInherit = $Ci; InheritOnly = $InheritOnly }
    }
}

Describe 'Get-RequiredSaclRules' {
    It 'verlangt Jeder/Erfolg/OI+CI auf Schreiben, Löschen, Rechte und Besitz (wie SaclRequirements.WriteAndDeleteMask)' {
        $r = @(Get-RequiredSaclRules)
        $r[0].Sid | Should -Be 'S-1-1-0'
        $r[0].Mask | Should -Be 0x000D0156
        $r[0].ObjectInherit | Should -BeTrue
        $r[0].ContainerInherit | Should -BeTrue
    }

    It 'verlangt zusätzlich ListDirectory nur auf Ordnern (CI, nicht OI), damit Ordner-Anlagen einen Benutzernachweis haben (#57)' {
        $r = @(Get-RequiredSaclRules)
        $r.Count | Should -Be 2
        $r[1].Sid | Should -Be 'S-1-1-0'
        $r[1].Mask | Should -Be 0x1
        $r[1].Success | Should -BeTrue
        $r[1].ContainerInherit | Should -BeTrue
        $r[1].ObjectInherit | Should -BeFalse
        $r[1].InheritOnly | Should -BeFalse
    }
}

Describe 'Test-SaclRuleCovered' {
    It 'erkennt eine passende Regel' {
        Test-SaclRuleCovered -Existing @(New-Rule) -Required (Get-RequiredSaclRules)[0] | Should -BeTrue
    }

    It 'erkennt fehlende Rechte' {
        Test-SaclRuleCovered -Existing @(New-Rule -Mask 0x6) -Required (Get-RequiredSaclRules)[0] | Should -BeFalse
    }

    It 'lässt eine nur vererbende Regel nicht für den Ordner selbst gelten' {
        Test-SaclRuleCovered -Existing @(New-Rule -InheritOnly $true) -Required (Get-RequiredSaclRules)[0] | Should -BeFalse
    }

    It 'verlangt die Vererbung an Dateien und Unterordner' {
        Test-SaclRuleCovered -Existing @(New-Rule -Oi $false) -Required (Get-RequiredSaclRules)[0] | Should -BeFalse
    }

    It 'zählt nur Erfolgsüberwachung desselben Prinzipals' {
        Test-SaclRuleCovered -Existing @(New-Rule -Flags 'Failure') -Required (Get-RequiredSaclRules)[0] | Should -BeFalse
        Test-SaclRuleCovered -Existing @(New-Rule -Sid 'S-1-5-11') -Required (Get-RequiredSaclRules)[0] | Should -BeFalse
    }

    It 'setzt die Rechte aus mehreren Regeln zusammen' {
        Test-SaclRuleCovered -Existing @((New-Rule -Mask 0x000D0000), (New-Rule -Mask 0x156)) -Required (Get-RequiredSaclRules)[0] | Should -BeTrue
    }
}

Describe 'ConvertFrom-AuditpolBackup' {
    It 'liest den numerischen Wert je Unterkategorie-GUID (sprachunabhängig, auditpol /backup)' {
        $csv = @(
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value',
            'FS1,System,Dateisystem,{0CCE921D-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,3',
            'FS1,System,Handleänderung,{0CCE9223-69AE-11D9-BED3-505054503030},Keine Überwachung,,0',
            'FS1,System,IPsec Driver,,,,'
        )
        $r = ConvertFrom-AuditpolBackup -Lines $csv
        $r['{0CCE921D-69AE-11D9-BED3-505054503030}'] | Should -Be 3
        $r['{0CCE9223-69AE-11D9-BED3-505054503030}'] | Should -Be 0
        $r.Count | Should -Be 2
    }
}

Describe 'Test-AuditSuccessEnabled' {
    It 'wertet die Erfolgsflagge (Bit 1) aus' {
        Test-AuditSuccessEnabled -Value 3 | Should -BeTrue
        Test-AuditSuccessEnabled -Value 1 | Should -BeTrue
        Test-AuditSuccessEnabled -Value 0 | Should -BeFalse
        Test-AuditSuccessEnabled -Value 2 | Should -BeFalse
    }
}
