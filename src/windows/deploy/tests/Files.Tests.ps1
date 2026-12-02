# Pester-5-Tests: Abgleich der veröffentlichten Dateien mit dem Installationsverzeichnis (TestDrive)

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install-service.ps1')
}

Describe 'Get-InstallFileChanges und Sync-InstallFiles' {
    BeforeEach {
        $src = Join-Path $TestDrive ('pub-' + [guid]::NewGuid().ToString('N'))
        $dst = Join-Path $TestDrive ('inst-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $src 'runtimes') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $src 'a.dll') -Value 'A1'
        Set-Content -LiteralPath (Join-Path $src 'runtimes' 'b.dll') -Value 'B1'
    }

    It 'meldet alle Dateien eines leeren Ziels als geändert' {
        @(Get-InstallFileChanges -Source $src -Destination $dst) | Should -HaveCount 2
    }

    It 'kopiert neue und geänderte Dateien, entfernt verwaiste und ist danach ohne Änderungen' {
        New-Item -ItemType Directory -Path $dst | Out-Null
        Set-Content -LiteralPath (Join-Path $dst 'alt.dll') -Value 'X'
        Sync-InstallFiles -Source $src -Destination $dst
        Get-Content -LiteralPath (Join-Path $dst 'runtimes' 'b.dll') | Should -Be 'B1'
        Test-Path (Join-Path $dst 'alt.dll') | Should -BeFalse
        @(Get-InstallFileChanges -Source $src -Destination $dst) | Should -HaveCount 0
    }

    It 'erkennt geänderte Inhalte' {
        Sync-InstallFiles -Source $src -Destination $dst
        Set-Content -LiteralPath (Join-Path $src 'a.dll') -Value 'A2'
        @(Get-InstallFileChanges -Source $src -Destination $dst) | Should -Be @('a.dll')
    }

    It 'kopiert mit -WhatIf nichts' {
        Sync-InstallFiles -Source $src -Destination $dst -WhatIf
        Test-Path $dst | Should -BeFalse
    }
}

Describe 'Reparse-Points (Symlinks/Junctions)' {
    BeforeEach {
        $root = Join-Path $TestDrive ('rp-' + [guid]::NewGuid().ToString('N'))
        $outside = Join-Path $TestDrive ('fremd-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $root 'daten') -Force | Out-Null
        New-Item -ItemType Directory -Path $outside | Out-Null
        Set-Content -LiteralPath (Join-Path $outside 'wichtig.txt') -Value 'bleibt'
        Set-Content -LiteralPath (Join-Path $root 'daten' 'spool.db') -Value 'x'
        $locked = New-Object System.Collections.Generic.List[string]
        Mock Lock-DirectoryForDeletion { $locked.Add($Path) }
        Mock Get-ItemOwnerSid { 'S-1-5-32-544' }
    }

    It 'Test-ReparsePoint erkennt Links und nur Links' {
        $link = Join-Path $root 'link'
        New-Item -ItemType SymbolicLink -Path $link -Target $outside | Out-Null
        Test-ReparsePoint -Path $link | Should -BeTrue
        Test-ReparsePoint -Path $root | Should -BeFalse
        Test-ReparsePoint -Path (Join-Path $root 'fehlt') | Should -BeFalse
    }

    It 'Remove-DirectoryTree folgt keinem Link innerhalb des Baums' {
        New-Item -ItemType SymbolicLink -Path (Join-Path $root 'daten' 'link') -Target $outside | Out-Null
        Remove-DirectoryTree -Path $root
        Test-Path $root | Should -BeFalse
        Get-Content -LiteralPath (Join-Path $outside 'wichtig.txt') | Should -Be 'bleibt'
    }

    It 'Remove-DirectoryTree entfernt einen Link als Wurzel nur selbst' {
        $link = Join-Path $TestDrive ('wurzel-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType SymbolicLink -Path $link -Target $outside | Out-Null
        Remove-DirectoryTree -Path $link
        Test-Path $link | Should -BeFalse
        Get-Content -LiteralPath (Join-Path $outside 'wichtig.txt') | Should -Be 'bleibt'
    }
}

Describe 'Remove-DirectoryTree sperrt vor dem Absteigen' {
    It 'sperrt jedes echte Verzeichnis, bevor es dessen Inhalt aufzählt, nie einen Link' {
        $root = Join-Path $TestDrive ('lock-' + [guid]::NewGuid().ToString('N'))
        $outside = Join-Path $TestDrive ('ziel-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $root 'a' 'b') -Force | Out-Null
        New-Item -ItemType Directory -Path $outside | Out-Null
        New-Item -ItemType SymbolicLink -Path (Join-Path $root 'a' 'link') -Target $outside | Out-Null
        $locked = New-Object System.Collections.Generic.List[string]
        Mock Get-ItemOwnerSid { 'S-1-5-32-544' }
        # Beim Sperren muss der Inhalt noch vollständig vorhanden sein (gesperrt wird vor dem Aufzählen und Löschen)
        Mock Lock-DirectoryForDeletion { $locked.Add($Path); $snapshot[$Path] = @(Get-ChildItem -LiteralPath $Path -Force -Name) }
        $snapshot = @{}
        Remove-DirectoryTree -Path $root
        $snapshot[(Join-Path $root 'a')] | Sort-Object | Should -Be @('b', 'link')
        @($locked) | Should -Be @($root, (Join-Path $root 'a'), (Join-Path $root 'a' 'b'))
        Test-Path $outside | Should -BeTrue
    }
}

Describe 'Get-DirectoryContentViolations' {
    BeforeEach {
        $root = Join-Path $TestDrive ('scan-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $root 'secrets') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $root 'secrets' 'a.secret') -Value 'x'
        Mock Get-ItemOwnerSid { 'S-1-5-32-544' }
        Mock Get-FileLinkCount { 1 }
    }

    It 'akzeptiert einen sauberen Baum' {
        @(Get-DirectoryContentViolations -Path $root -AllowedOwnerSids @('S-1-5-18', 'S-1-5-32-544')) | Should -HaveCount 0
    }

    It 'meldet Links, ohne ihnen zu folgen' {
        $outside = Join-Path $TestDrive ('x-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $outside | Out-Null
        New-Item -ItemType SymbolicLink -Path (Join-Path $root 'secrets' 'link') -Target $outside | Out-Null
        $v = @(Get-DirectoryContentViolations -Path $root -AllowedOwnerSids @('S-1-5-32-544'))
        $v | Should -HaveCount 1
        $v[0] | Should -Match 'Reparse'
    }

    It 'meldet Dateien mit mehreren harten Links' {
        Mock Get-FileLinkCount { 2 }
        (@(Get-DirectoryContentViolations -Path $root -AllowedOwnerSids @('S-1-5-32-544')) -join ' ') | Should -Match 'harte Links'
    }

    It 'meldet Einträge fremder Besitzer' {
        Mock Get-ItemOwnerSid { if ($Path -like '*a.secret') { 'S-1-5-32-545' } else { 'S-1-5-32-544' } }
        (@(Get-DirectoryContentViolations -Path $root -AllowedOwnerSids @('S-1-5-32-544')) -join ' ') | Should -Match 'S-1-5-32-545'
    }
}

Describe 'Test-AccessMaskGrantsWrite' {
    It 'wertet wie SecretAccessMask (fail-closed)' -TestCases @(
        @{ Mask = 0x1200A9; Write = $false }, @{ Mask = 0x2; Write = $true }, @{ Mask = 0x4; Write = $true },
        @{ Mask = 0x1F01FF; Write = $true }, @{ Mask = [int]0x80000000; Write = $false }, @{ Mask = 0x10000000; Write = $true }
    ) {
        Test-AccessMaskGrantsWrite -Mask $Mask | Should -Be $Write
    }
}

Describe 'Remove-DirectoryTree prüft vor dem Sperren' {
    BeforeEach {
        $root = Join-Path $TestDrive ('own-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $root 'a' 'b') -Force | Out-Null
        $sequence = New-Object System.Collections.Generic.List[string]
        Mock Lock-DirectoryForDeletion { $sequence.Add("lock $Path") }
    }

    It 'prüft den Besitzer jedes Verzeichnisses vor dessen Sperre' {
        Mock Get-ItemOwnerSid { $sequence.Add("owner $Path"); 'S-1-5-32-544' }
        Remove-DirectoryTree -Path $root
        $a = Join-Path $root 'a'
        $sequence.IndexOf("owner $root") | Should -BeLessThan $sequence.IndexOf("lock $root")
        $sequence.IndexOf("owner $a") | Should -BeGreaterThan $sequence.IndexOf("lock $root")
        $sequence.IndexOf("owner $a") | Should -BeLessThan $sequence.IndexOf("lock $a")
    }

    It 'bricht vor dem Sperren eines fremden Verzeichnisses ab und löscht es nicht' {
        $b = Join-Path $root 'a' 'b'
        Mock Get-ItemOwnerSid { if ($Path -eq $b) { 'S-1-5-32-545' } else { 'S-1-5-32-544' } }
        { Remove-DirectoryTree -Path $root } | Should -Throw '*Besitzer*S-1-5-32-545*'
        $sequence | Should -Not -Contain "lock $b"
        Test-Path $b | Should -BeTrue
    }

    It 'reicht die zulässigen Besitzer an die Sperre weiter (Besitzerprüfung auf dem Handle)' {
        Mock Get-ItemOwnerSid { 'S-1-5-32-544' }
        $allowed = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-21-1-2-3-1001')
        Remove-DirectoryTree -Path $root -AllowedOwnerSids $allowed
        Should -Invoke Lock-DirectoryForDeletion -Times 3 -Exactly -ParameterFilter { $AllowedOwnerSids -contains 'S-1-5-21-1-2-3-1001' }
    }

    It 'lässt zusätzliche Besitzer (Dienstkonto) zu' {
        Mock Get-ItemOwnerSid { 'S-1-5-21-1-2-3-1001' }
        Remove-DirectoryTree -Path $root -AllowedOwnerSids @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-21-1-2-3-1001')
        Test-Path $root | Should -BeFalse
    }
}

Describe 'Native Hilfstypen' {
    # Handle-Kette für ACLs: siehe HandleChain.Tests.ps1
    It 'übersetzt die Abfrage der harten Links' {
        $name = 'SfamLinkTest' + [guid]::NewGuid().ToString('N')
        Add-Type -TypeDefinition ((Get-FileLinkNativeSource) -replace 'SfamFileLinkInfo', $name)
        ($name -as [type]).GetMethod('LinkCount') | Should -Not -BeNullOrEmpty
    }
}
