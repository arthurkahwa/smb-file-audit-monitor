# Pester-5-Tests: SACL der überwachten Freigaben (set-share-sacl.ps1), nur die reine Auswertung (kein Windows nötig)

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'set-share-sacl.ps1')

    $script:Everyone = 'S-1-1-0'
    $script:WriteMask = 0xD0156

    function New-Rule([string]$Sid = $script:Everyone, [long]$Mask = $script:WriteMask, [bool]$Container = $true,
        [bool]$Objects = $true, [bool]$NoPropagate = $false, [bool]$InheritOnly = $false, [bool]$Success = $true) {
        [pscustomobject]@{
            Sid = $Sid; Mask = $Mask; ContainerInherit = $Container; ObjectInherit = $Objects
            NoPropagateInherit = $NoPropagate; InheritOnly = $InheritOnly; Success = $Success
        }
    }
}

Describe 'Get-RequiredShareAuditRules' {
    It 'verlangt Schreiben/Löschen (OI/CI) und ListDirectory nur auf Ordnern (CI, #57)' {
        $rules = @(Get-RequiredShareAuditRules)

        $rules | Should -HaveCount 2
        $write = $rules | Where-Object Name -eq 'SchreibenLoeschen'
        $write.Mask | Should -Be $script:WriteMask
        $write.ContainerInherit | Should -BeTrue
        $write.ObjectInherit | Should -BeTrue
        $list = $rules | Where-Object Name -eq 'OrdnerAuflisten'
        $list.Mask | Should -Be 0x1
        $list.ContainerInherit | Should -BeTrue
        $list.ObjectInherit | Should -BeFalse
    }

    It 'mit Lese-Überwachung ReadData auf Ordnern und Dateien statt nur auf Ordnern' {
        $rules = @(Get-RequiredShareAuditRules -ReadAuditing)

        $rules | Should -HaveCount 2
        $read = $rules | Where-Object Name -eq 'Lesen'
        $read.Mask | Should -Be 0x1
        $read.ObjectInherit | Should -BeTrue
    }
}

Describe 'Get-MissingShareAuditRules' {
    It 'ohne Einträge fehlt alles' {
        @(Get-MissingShareAuditRules -Existing @() -Required (Get-RequiredShareAuditRules)) | Should -HaveCount 2
    }

    It 'bisherige SACL (nur Schreiben/Löschen): es fehlt nur ListDirectory auf Ordnern' {
        $missing = @(Get-MissingShareAuditRules -Existing @(New-Rule) -Required (Get-RequiredShareAuditRules))

        $missing | Should -HaveCount 1
        $missing[0].Name | Should -Be 'OrdnerAuflisten'
    }

    It 'vollständige SACL: nichts fehlt (idempotent)' {
        $existing = @((New-Rule), (New-Rule -Mask 0x1 -Objects $false))

        @(Get-MissingShareAuditRules -Existing $existing -Required (Get-RequiredShareAuditRules)) | Should -HaveCount 0
    }

    It 'ReadData auf Ordnern und Dateien deckt ListDirectory auf Ordnern ab' {
        $existing = @((New-Rule), (New-Rule -Mask 0x1))

        @(Get-MissingShareAuditRules -Existing $existing -Required (Get-RequiredShareAuditRules)) | Should -HaveCount 0
    }

    It 'GENERIC_ALL deckt alle Rechte ab' {
        $existing = @(New-Rule -Mask 0x10000000)

        @(Get-MissingShareAuditRules -Existing $existing -Required (Get-RequiredShareAuditRules)) | Should -HaveCount 0
    }

    It '<Szenario> deckt nicht ab' -TestCases @(
        @{ Szenario = 'anderer Prinzipal'; Sid = 'S-1-5-21-1-2-3-1001'; Success = $true; NoPropagate = $false; Container = $true; Objects = $false }
        @{ Szenario = 'nur Fehlversuche'; Sid = 'S-1-1-0'; Success = $false; NoPropagate = $false; Container = $true; Objects = $false }
        @{ Szenario = 'nur eine Ebene'; Sid = 'S-1-1-0'; Success = $true; NoPropagate = $true; Container = $true; Objects = $false }
        @{ Szenario = 'nur Dateien'; Sid = 'S-1-1-0'; Success = $true; NoPropagate = $false; Container = $false; Objects = $true }
    ) {
        param($Szenario, $Sid, $Success, $NoPropagate, $Container, $Objects)
        $rule = New-Rule -Sid $Sid -Mask 0x1 -Container $Container -Objects $Objects -NoPropagate $NoPropagate -Success $Success
        $missing = @(Get-MissingShareAuditRules -Existing @((New-Rule), $rule) -Required (Get-RequiredShareAuditRules))

        $missing | Should -HaveCount 1 -Because $Szenario
    }

    It 'Lese-Überwachung: ListDirectory nur auf Ordnern genügt nicht' {
        $existing = @((New-Rule), (New-Rule -Mask 0x1 -Objects $false))
        $missing = @(Get-MissingShareAuditRules -Existing $existing -Required (Get-RequiredShareAuditRules -ReadAuditing))

        $missing | Should -HaveCount 1
        $missing[0].Name | Should -Be 'Lesen'
    }
}

Describe 'set-share-sacl.ps1' {
    It 'ist UTF-8 mit BOM, ohne typografische Anführungszeichen und verlangt höchstens PowerShell 5.1' {
        $path = Join-Path $PSScriptRoot '..' 'set-share-sacl.ps1'
        $bytes = [System.IO.File]::ReadAllBytes($path)
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeTrue
        $quotes = '[' + (-join (@(0x2018, 0x2019, 0x201C, 0x201D, 0x201E) | ForEach-Object { [char]$_ })) + ']'
        [System.IO.File]::ReadAllText($path) | Should -Not -Match $quotes
        [System.IO.File]::ReadAllText($path) | Should -Match '(?m)^#Requires -Version 5\.1'
    }
}
