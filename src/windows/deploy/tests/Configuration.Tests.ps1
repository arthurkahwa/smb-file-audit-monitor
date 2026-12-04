# Pester-5-Tests: reine Konfigurationslogik (Konto, Umgebung, Fristen, ACL-Richtlinie, Benutzerrechte)

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install-service.ps1')
}

Describe 'Get-ServiceAccountKind' {
    It 'erkennt das lokale Systemkonto' -TestCases @(
        @{ Account = 'LocalSystem' }, @{ Account = 'NT AUTHORITY\SYSTEM' }, @{ Account = 'SYSTEM' }
    ) {
        Get-ServiceAccountKind -Account $Account | Should -Be 'System'
    }

    It 'erkennt ein gMSA am abschließenden $' {
        Get-ServiceAccountKind -Account 'DOMAENE\svc-watcher$' | Should -Be 'Gmsa'
    }

    It 'behandelt sonstige Konten als Benutzerkonto mit Passwort' {
        Get-ServiceAccountKind -Account 'DOMAENE\svc-watcher' | Should -Be 'User'
    }

    It 'lehnt virtuelle und eingeschränkte Dienstkonten ab' -TestCases @(
        @{ Account = 'NT SERVICE\SmbFileAuditMonitor' }, @{ Account = 'NT AUTHORITY\LocalService' },
        @{ Account = 'NT AUTHORITY\NetworkService' }, @{ Account = '' }
    ) {
        { Get-ServiceAccountKind -Account $Account } | Should -Throw
    }
}

Describe 'Get-ScStartName' {
    It 'übersetzt das Systemkonto in LocalSystem' {
        Get-ScStartName -Account 'NT AUTHORITY\SYSTEM' | Should -Be 'LocalSystem'
    }
    It 'übernimmt andere Konten unverändert' {
        Get-ScStartName -Account 'DOMAENE\svc-watcher$' | Should -Be 'DOMAENE\svc-watcher$'
    }
}

Describe 'Get-StopTimeoutMilliseconds' {
    It 'liefert ShutdownDeadlineSeconds + 15 s in Millisekunden' {
        Get-StopTimeoutMilliseconds -ShutdownDeadlineSeconds 25 | Should -Be 40000
    }
}

Describe 'Get-ServiceEnvironmentEntries' {
    It 'setzt immer DOTNET_ENVIRONMENT' {
        $entries = @(Get-ServiceEnvironmentEntries -Environment 'Production')
        $entries | Should -Be @('DOTNET_ENVIRONMENT=Production')
    }

    It 'ergänzt optionale Werte als Konfigurationsschlüssel mit doppeltem Unterstrich, sortiert' {
        $entries = @(Get-ServiceEnvironmentEntries -Environment 'Development' -DisplayName 'FS01' `
            -ConnectionString 'Server=sql;Database=FileAuditDb;Integrated Security=true' `
            -DataDirectory 'C:\ProgramData\X\Watcher' -LogDirectory 'C:\ProgramData\X\Watcher\logs')
        $entries | Should -Be @(
            'ConnectionStrings__FileAudit=Server=sql;Database=FileAuditDb;Integrated Security=true',
            'DOTNET_ENVIRONMENT=Development',
            'Paths__DataDirectory=C:\ProgramData\X\Watcher',
            'Paths__LogDirectory=C:\ProgramData\X\Watcher\logs',
            'ServerIdentity__DisplayName=FS01'
        )
    }

    It 'lehnt eine Verbindungszeichenfolge mit Passwort ab' -TestCases @(
        @{ Cs = 'Server=sql;User ID=sa;Password=geheim' }, @{ Cs = 'Server=sql;pwd=geheim' }
    ) {
        $err = { Get-ServiceEnvironmentEntries -Environment 'Development' -ConnectionString $Cs } | Should -Throw -PassThru
        $err.Exception.Message | Should -Not -Match 'geheim'
    }
}

Describe 'Test-ProgramDataPath' {
    It 'akzeptiert absolute Pfade unterhalb von ProgramData' {
        Test-ProgramDataPath -Path 'C:\ProgramData\SmbFileAuditMonitor\Watcher' -ProgramData 'C:\ProgramData' | Should -BeTrue
    }
    It 'lehnt relative, fremde und ausbrechende Pfade ab' -TestCases @(
        @{ P = 'Watcher' }, @{ P = 'D:\Daten' }, @{ P = 'C:\ProgramData' }, @{ P = 'C:\ProgramData\..\Windows' },
        @{ P = 'C:\ProgramDataX\a' }
    ) {
        Test-ProgramDataPath -Path $P -ProgramData 'C:\ProgramData' | Should -BeFalse
    }
}

Describe 'Get-DirectoryAclViolations' {
    BeforeAll {
        $svc = 'S-1-5-21-1-2-3-1001'
        function New-Ace([string]$Sid, [bool]$Inherited = $false) {
            [pscustomobject]@{ Sid = $Sid; IsAllow = $true; IsInherited = $Inherited }
        }
    }

    It 'akzeptiert eine geschützte ACL mit SYSTEM, Administratoren und Dienstkonto' {
        $acl = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; AccessRulesProtected = $true
            Aces = @((New-Ace 'S-1-5-18'), (New-Ace 'S-1-5-32-544'), (New-Ace $svc)) }
        @(Get-DirectoryAclViolations -Acl $acl -ServiceAccountSid $svc) | Should -HaveCount 0
    }

    It 'meldet Vererbung, fremden Besitzer, fremde und fehlende Einträge' {
        $acl = [pscustomobject]@{ OwnerSid = 'S-1-5-21-9'; AccessRulesProtected = $false
            Aces = @((New-Ace 'S-1-5-18'), (New-Ace 'S-1-5-32-545' $true)) }
        $v = @(Get-DirectoryAclViolations -Acl $acl -ServiceAccountSid $svc)
        $v | Should -HaveCount 5
        ($v -join ' ') | Should -Match 'Vererbung'
        ($v -join ' ') | Should -Match 'S-1-5-32-545'
        ($v -join ' ') | Should -Match 'Besitzer'
        ($v -join ' ') | Should -Match ([regex]::Escape($svc))
    }
}

Describe 'Benutzerrechte (secedit)' {
    It 'liest die SID-Liste eines Rechts aus dem Export' {
        $lines = @('[Unicode]', 'Unicode=yes', '[Privilege Rights]',
            'SeSecurityPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-1001',
            'SeBatchLogonRight = *S-1-5-32-544')
        $sids = @(Get-UserRightSids -SeceditLines $lines -Right 'SeSecurityPrivilege')
        $sids | Should -Be @('S-1-5-32-544', 'S-1-5-21-1-2-3-1001')
    }

    It 'löst Kontonamen aus dem Export in SIDs auf (secedit schreibt auflösbare Konten, z. B. gMSAs, mit Namen)' {
        Mock Resolve-AccountNameToSid { if ($Name -eq 'sfam-w-fs1$') { 'S-1-5-21-1-2-3-2005' } else { $null } }
        $lines = @('[Privilege Rights]', 'SeServiceLogonRight = sfam-w-fs1$,*S-1-5-80-0,unbekannt')
        $sids = @(Get-UserRightSids -SeceditLines $lines -Right 'SeServiceLogonRight')
        $sids | Should -Be @('S-1-5-21-1-2-3-2005', 'S-1-5-80-0', 'unbekannt')
    }

    It 'liefert eine leere Liste für fehlende Rechte' {
        @(Get-UserRightSids -SeceditLines @('[Privilege Rights]') -Right 'SeServiceLogonRight') | Should -HaveCount 0
    }

    It 'erzeugt eine INF-Datei mit genau dem einen Recht' {
        $inf = ConvertTo-UserRightInf -Right 'SeSecurityPrivilege' -Sids @('S-1-5-32-544', 'S-1-5-21-1-2-3-1001')
        $inf | Should -Match '\[Privilege Rights\]'
        $inf | Should -Match 'SeSecurityPrivilege = \*S-1-5-32-544,\*S-1-5-21-1-2-3-1001'
        $inf | Should -Match 'signature="\$CHICAGO\$"'
    }
}

Describe 'ConvertTo-CommandLineArgument' {
    It 'quotiert nach den Regeln der C-Laufzeit' -TestCases @(
        @{ In = 'auto'; Out = 'auto' }
        @{ In = 'binPath='; Out = 'binPath=' }
        @{ In = ''; Out = '""' }
        @{ In = 'SMB File Audit Monitor'; Out = '"SMB File Audit Monitor"' }
        @{ In = '"C:\Program Files\x.exe"'; Out = '"\"C:\Program Files\x.exe\""' }
        @{ In = 'C:\Pfad mit\'; Out = '"C:\Pfad mit\\"' }
    ) {
        ConvertTo-CommandLineArgument -Value $In | Should -BeExactly $Out
    }
}

Describe 'ConvertTo-UserRightInf mit Kontonamen' {
    It 'setzt den Stern nur vor SIDs' {
        ConvertTo-UserRightInf -Right 'SeBatchLogonRight' -Sids @('S-1-5-32-544', 'Sicherungskonto') | Should -Match 'SeBatchLogonRight = \*S-1-5-32-544,Sicherungskonto'
    }
}
