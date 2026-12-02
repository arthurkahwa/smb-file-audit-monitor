# Pester-5-Tests: ACL-Änderungen über eine Handle-Kette (Issue #45, TOCTOU in Zwischenpfaden)
# Die nativen Aufrufe (CreateFileW, NtCreateFile, GetFinalPathNameByHandleW, SetSecurityInfo) sind über dünne
# Adapter gemockt; Handles sind hier einfache Objekte mit dem Pfad, den sie tatsächlich bezeichnen.

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install-service.ps1')

    function Register-HandleMocks {
        Mock Open-RootDirectoryHandle { $log.Add("root $Path"); [pscustomobject]@{ Path = $Path } }
        Mock Open-ChildDirectoryHandle {
            $log.Add("child $($Parent.Path)|$Name|create=$([bool]$Create)|write=$([bool]$ForWrite)")
            $target = Join-WindowsPath $Parent.Path $Name
            if ($redirect.ContainsKey($target)) { $target = $redirect[$target] }
            [pscustomobject]@{ Path = $target }
        }
        Mock Get-HandleFinalPath { '\\?\' + $Handle.Path }
        Mock Get-HandleAttributes { 0x10 }
        Mock Get-HandleOwnerSid { 'S-1-5-32-544' }
        Mock Set-HandleSecurity { $log.Add("set $($Handle.Path)") }
        Mock Close-NativeHandle { $log.Add("close $($Handle.Path)") }
    }
}

Describe 'Test-WindowsPathEqual' {
    It 'vergleicht normalisiert und ohne Groß-/Kleinschreibung' -TestCases @(
        @{ A = '\\?\C:\ProgramData\SmbFileAuditMonitor'; B = 'C:\ProgramData\SmbFileAuditMonitor'; Equal = $true }
        @{ A = '\\?\c:\programdata\smbfileauditmonitor\'; B = 'C:\ProgramData\SmbFileAuditMonitor'; Equal = $true }
        @{ A = '\\?\C:\'; B = 'C:\'; Equal = $true }
        @{ A = '\\?\UNC\srv\share\x'; B = '\\srv\share\x'; Equal = $true }
        @{ A = '\\?\D:\Fremd\Watcher'; B = 'C:\ProgramData\SmbFileAuditMonitor\Watcher'; Equal = $false }
        @{ A = '\\?\C:\ProgramData\SmbFileAuditMonitorX'; B = 'C:\ProgramData\SmbFileAuditMonitor'; Equal = $false }
    ) {
        Test-WindowsPathEqual -Actual $A -Expected $B | Should -Be $Equal
    }
}

Describe 'Set-DirectoryAclByHandle' {
    BeforeEach {
        $log = New-Object System.Collections.Generic.List[string]
        $redirect = @{}
        $sd = [byte[]](1, 2, 3)
        Register-HandleMocks
    }

    It 'öffnet nur die Laufwerkswurzel per Pfad und jede Komponente relativ zum Eltern-Handle' {
        Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor\Watcher' -SecurityDescriptor $sd
        @($log | Where-Object { $_ -like 'root *' -or $_ -like 'child *' }) | Should -Be @(
            'root C:\'
            'child C:\|ProgramData|create=False|write=False'
            'child C:\ProgramData|SmbFileAuditMonitor|create=False|write=False'
            'child C:\ProgramData\SmbFileAuditMonitor|Watcher|create=False|write=True')
        $log | Should -Contain 'set C:\ProgramData\SmbFileAuditMonitor\Watcher'
    }

    It 'legt mit -Create nur die letzte Komponente an und übergibt ihr die Sicherheitsbeschreibung' {
        Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor' -SecurityDescriptor $sd -Create
        $log | Should -Contain 'child C:\|ProgramData|create=False|write=False'
        $log | Should -Contain 'child C:\ProgramData|SmbFileAuditMonitor|create=True|write=True'
        Should -Invoke Open-ChildDirectoryHandle -Times 1 -ParameterFilter { $Create -and $null -ne $SecurityDescriptor -and $SecurityDescriptor.Length -eq 3 }
    }

    It 'prüft nach jedem Öffnen den Endpfad des Handles' {
        Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor\Watcher' -SecurityDescriptor $sd
        Should -Invoke Get-HandleFinalPath -Times 4 -Exactly
    }

    It 'bricht vor jeder ACL-Änderung ab, wenn eine Zwischenkomponente auf ein fremdes Ziel zeigt' {
        $redirect['C:\ProgramData\SmbFileAuditMonitor'] = 'D:\Fremd'
        { Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor\Watcher' -SecurityDescriptor $sd } |
            Should -Throw '*Endpfad*D:\Fremd*'
        ($log | Where-Object { $_ -like 'set *' }) | Should -BeNullOrEmpty
        ($log | Where-Object { $_ -like 'child *|Watcher|*' }) | Should -BeNullOrEmpty
    }

    It 'bricht ab, wenn die Wurzel selbst umgelenkt ist' {
        Mock Get-HandleFinalPath { if ($Handle.Path -eq 'C:\') { '\\?\E:\' } else { '\\?\' + $Handle.Path } }
        { Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor' -SecurityDescriptor $sd } | Should -Throw '*Endpfad*'
        ($log | Where-Object { $_ -like 'set *' }) | Should -BeNullOrEmpty
    }

    It 'bricht ab, wenn ein Glied ein Reparse-Point ist' {
        Mock Get-HandleAttributes { if ($Handle.Path -like '*\SmbFileAuditMonitor') { 0x410 } else { 0x10 } }
        { Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor\Watcher' -SecurityDescriptor $sd } | Should -Throw '*Reparse*'
        ($log | Where-Object { $_ -like 'set *' }) | Should -BeNullOrEmpty
    }

    It 'bricht ab, wenn das Ziel kein Verzeichnis ist' {
        Mock Get-HandleAttributes { if ($Handle.Path -like '*\Watcher') { 0x20 } else { 0x10 } }
        { Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor\Watcher' -SecurityDescriptor $sd } | Should -Throw '*Verzeichnis*'
        ($log | Where-Object { $_ -like 'set *' }) | Should -BeNullOrEmpty
    }

    It 'prüft den Besitzer des Ziels auf dem Handle vor dem Schreiben' {
        Mock Get-HandleOwnerSid { 'S-1-5-21-9-9-9-500' }
        { Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor' -SecurityDescriptor $sd } | Should -Throw '*Besitzer*S-1-5-21-9-9-9-500*'
        ($log | Where-Object { $_ -like 'set *' }) | Should -BeNullOrEmpty
    }

    It 'lässt zusätzliche Besitzer zu' {
        Mock Get-HandleOwnerSid { 'S-1-5-21-1-2-3-1001' }
        Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor' -SecurityDescriptor $sd `
            -AllowedOwnerSids @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-21-1-2-3-1001')
        $log | Should -Contain 'set C:\ProgramData\SmbFileAuditMonitor'
    }

    It 'schließt alle Handles, auch nach einem Abbruch' {
        $redirect['C:\ProgramData\SmbFileAuditMonitor'] = 'D:\Fremd'
        { Set-DirectoryAclByHandle -Path 'C:\ProgramData\SmbFileAuditMonitor\Watcher' -SecurityDescriptor $sd } | Should -Throw
        @($log | Where-Object { $_ -like 'close *' }) | Should -Be @('close D:\Fremd', 'close C:\ProgramData', 'close C:\')
    }

    It 'lehnt relative Pfade ab' {
        { Set-DirectoryAclByHandle -Path 'ProgramData\x' -SecurityDescriptor $sd } | Should -Throw
        $log | Should -HaveCount 0
    }
}

Describe 'Set-ProtectedDirectoryAcl und Lock-DirectoryForDeletion' {
    BeforeEach {
        Mock Set-DirectoryAclByHandle { }
        # DirectorySecurity ist nur unter Windows verfügbar
        Mock New-ProtectedDirectorySecurityDescriptor { , [byte[]](1, 2, 3) }
    }

    It 'setzt die ACL über die Handle-Kette und legt fehlende Verzeichnisse nur mit -Create an' {
        Set-ProtectedDirectoryAcl -Path 'C:\ProgramData\SmbFileAuditMonitor' -Sids @('S-1-5-18', 'S-1-5-32-544') -Create
        Should -Invoke Set-DirectoryAclByHandle -Times 1 -ParameterFilter { $Path -eq 'C:\ProgramData\SmbFileAuditMonitor' -and $Create }
    }

    It 'legt beim Sperren vor dem Löschen nichts an und reicht die zulässigen Besitzer weiter' {
        Lock-DirectoryForDeletion -Path 'C:\ProgramData\SmbFileAuditMonitor\Watcher' -AllowedOwnerSids @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-21-1-2-3-1001')
        Should -Invoke Set-DirectoryAclByHandle -Times 1 -ParameterFilter {
            -not $Create -and $AllowedOwnerSids -contains 'S-1-5-21-1-2-3-1001' }
    }

    It 'legt Verzeichnisse nicht mehr per Pfad an' {
        $text = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..' 'install-service.ps1') -Raw
        $text | Should -Not -Match '\.Create\(\$security\)'
    }
}

Describe 'Native Quelle der Handle-Kette' {
    It 'öffnet relativ zum Eltern-Handle (NtCreateFile/RootDirectory) und liest den Endpfad' {
        $src = Get-DirectoryAclNativeSource
        $src | Should -Match 'NtCreateFile'
        $src | Should -Match 'RootDirectory'
        $src | Should -Match 'FILE_OPEN_REPARSE_POINT'
        $src | Should -Match 'GetFinalPathNameByHandleW'
        $src | Should -Match 'GetSecurityInfo'
        $src | Should -Match 'SetSecurityInfo'
    }

    It 'übersetzt unter C# 5 (Windows PowerShell 5.1)' {
        $name = 'SfamNativeTest' + [guid]::NewGuid().ToString('N')
        Add-Type -TypeDefinition ((Get-DirectoryAclNativeSource) -replace 'SfamDirectoryHandle', $name)
        $type = $name -as [type]
        foreach ($m in 'OpenRoot', 'OpenChild', 'GetFinalPath', 'GetAttributes', 'GetOwnerSid', 'SetSecurity') {
            $type.GetMethod($m) | Should -Not -BeNullOrEmpty -Because $m
        }
    }
}
