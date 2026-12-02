# Pester-5-Tests: Ablauf von Installation und Deinstallation gegen eine gemockte Windows-Umgebung

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install-service.ps1')

    $TestServiceSid = 'S-1-5-21-1-2-3-1001'
    $TestSecretText = 'U0VDUkVULUtFWS0wMTIzNDU2Nzg5LWFiY2RlZmdoaWprbG1ub3BxcnN0'   # Base64, 42 Byte

    function New-TestSecureString([string]$Text) {
        $s = New-Object System.Security.SecureString
        foreach ($c in $Text.ToCharArray()) { $s.AppendChar($c) }
        $s.MakeReadOnly()
        return $s
    }

    # Gemockte Windows-Umgebung: Dienst, Registry, Gruppen, Rechte, Verzeichnisse, Secret-Store
    function New-World {
        @{
            Admin         = $true
            Service       = $null
            Registry      = @{}
            Members       = @{ 'S-1-5-32-573' = @() }
            Rights        = @{ 'SeSecurityPrivilege' = @('S-1-5-32-544'); 'SeServiceLogonRight' = @(); 'SeBatchLogonRight' = @('S-1-5-32-544') }
            Dirs          = @{}
            Secrets       = New-Object System.Collections.Generic.List[string]
            Staged        = New-Object System.Collections.Generic.List[string]
            FileChanges   = @('SmbFileAuditMonitor.WatcherService.exe')
            Installed     = $false
            Reparse       = @()
            ContentViolations = @()
            Mutations     = New-Object System.Collections.Generic.List[string]
            AclLog        = New-Object System.Collections.Generic.List[string]
            AfterAcl      = $null
            DomainRole    = 3                          # 3 = Mitgliedsserver, 4/5 = Domänencontroller
            GroupName     = 'Ereignisprotokollleser'   # per SID aufgelöster (lokalisierter) Gruppenname
            DcPolicy      = $null                      # GptTmpl.inf der Default Domain Controllers Policy
        }
    }

    function Register-WorldMocks {
        Mock Test-IsAdministrator { $world.Admin }
        Mock Test-ReparsePoint { $world.Reparse -contains $Path }
        Mock Test-PublishedExecutable { $true }
        Mock Get-ProgramDataPath { 'C:\ProgramData' }
        Mock Get-ProgramFilesPath { 'C:\Program Files' }
        Mock Get-WatcherServiceConfig { $world.Service }
        Mock Invoke-ScExe {
            $world.Mutations.Add('sc ' + ($Arguments -join ' '))
            $verb = $Arguments[0]
            $opts = @{}
            for ($i = 2; $i + 1 -lt $Arguments.Count; $i += 2) { $opts[$Arguments[$i].TrimEnd('=')] = $Arguments[$i + 1] }
            switch ($verb) {
                'create' { $world.Service = @{ PathName = $opts['binPath']; StartName = 'LocalSystem'; StartMode = 'Auto'; State = 'Stopped' } }
                'config' {
                    if ($opts.ContainsKey('binPath')) { $world.Service.PathName = $opts['binPath'] }
                    if ($opts.ContainsKey('start')) { $world.Service.StartMode = 'Auto' }
                }
                'failure' {
                    $world.Registry["HKLM:\SYSTEM\CurrentControlSet\Services\$($Arguments[1])|FailureActions"] =
                        [byte[]](0x80, 0x51, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x14, 0, 0, 0, 1, 0, 0, 0, 0x88, 0x13, 0, 0)
                }
                'failureflag' { $world.Registry["HKLM:\SYSTEM\CurrentControlSet\Services\$($Arguments[1])|FailureActionsOnNonCrashFailures"] = 1 }
                'delete' { $world.Service = $null }
            }
            [pscustomobject]@{ ExitCode = 0; Output = '' }
        }
        Mock Set-ServiceLogon { $world.Mutations.Add("logon $StartName"); $world.Service.StartName = $StartName }
        Mock Get-RegistryValue { $world.Registry["$Path|$Name"] }
        Mock Set-RegistryValue { $world.Mutations.Add("reg $Path|$Name"); $world.Registry["$Path|$Name"] = $Value }
        Mock Remove-RegistryValue { $world.Mutations.Add("unreg $Path|$Name"); $world.Registry.Remove("$Path|$Name") }
        Mock Resolve-AccountSid { if ((Get-ServiceAccountKind -Account $Account) -eq 'System') { 'S-1-5-18' } else { $TestServiceSid } }
        # Auf einem Domänencontroller gibt es keine lokale SAM: die LocalAccounts-Cmdlets finden die Builtin-Gruppe nicht
        Mock Get-LocalGroupMemberSids { if ($world.DomainRole -ge 4) { throw "Group $GroupSid was not found." }; @($world.Members[$GroupSid]) }
        Mock Add-LocalGroupMemberSid {
            if ($world.DomainRole -ge 4) { throw "Group $GroupSid was not found." }
            $world.Mutations.Add("group+ $MemberSid"); $world.Members[$GroupSid] = @($world.Members[$GroupSid]) + $MemberSid
        }
        Mock Remove-LocalGroupMemberSid {
            if ($world.DomainRole -ge 4) { throw "Group $GroupSid was not found." }
            $world.Mutations.Add("group- $MemberSid"); $world.Members[$GroupSid] = @($world.Members[$GroupSid] | Where-Object { $_ -ne $MemberSid })
        }
        Mock Get-ComputerDomainRole { $world.DomainRole }
        Mock Resolve-SidName { if ($Sid -eq 'S-1-5-32-573') { $world.GroupName } else { throw "SID $Sid unbekannt." } }
        Mock Get-AdsiGroupMemberSids {
            if ($GroupName -ne $world.GroupName) { throw "Gruppe '$GroupName' nicht gefunden." }
            @($world.Members['S-1-5-32-573'])
        }
        Mock Add-AdsiGroupMemberSid {
            if ($GroupName -ne $world.GroupName) { throw "Gruppe '$GroupName' nicht gefunden." }
            $world.Mutations.Add("adsi+ $GroupName $MemberSid"); $world.Members['S-1-5-32-573'] = @($world.Members['S-1-5-32-573']) + $MemberSid
        }
        Mock Remove-AdsiGroupMemberSid {
            if ($GroupName -ne $world.GroupName) { throw "Gruppe '$GroupName' nicht gefunden." }
            $world.Mutations.Add("adsi- $GroupName $MemberSid")
            $world.Members['S-1-5-32-573'] = @($world.Members['S-1-5-32-573'] | Where-Object { $_ -ne $MemberSid })
        }
        Mock Get-DomainControllerPolicyLines { $world.DcPolicy }
        Mock Export-SeceditUserRights {
            @('[Privilege Rights]') + @($world.Rights.Keys | ForEach-Object { "$_ = " + (($world.Rights[$_] | ForEach-Object { "*$_" }) -join ',') })
        }
        Mock Import-SeceditUserRights {
            $lines = $InfContent -split "`r`n"
            $line = $lines | Where-Object { $_ -match '^Se\w+ = ' } | Select-Object -First 1
            $right = ($line -split ' = ')[0]
            $world.Mutations.Add("right $right")
            $world.Rights[$right] = @(Get-UserRightSids -SeceditLines $lines -Right $right)
        }
        Mock Get-DirectoryAclState { $world.Dirs[$Path] }
        Mock Set-ProtectedDirectoryAcl {
            $world.Mutations.Add("acl $Path")
            $world.AclLog.Add("$Path|$(@($Sids) -join ',')")
            if ($null -ne $world.AfterAcl) { & $world.AfterAcl $Path $Sids }
            $world.Dirs[$Path] = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; AccessRulesProtected = $true
                Aces = @($Sids | ForEach-Object { [pscustomobject]@{ Sid = $_; IsAllow = $true; IsInherited = $false } }) }
        }
        Mock Lock-DirectoryForDeletion {
            $world.Mutations.Add("lock $Path")
            $world.Dirs[$Path] = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; AccessRulesProtected = $true
                Aces = @(@('S-1-5-18', 'S-1-5-32-544') | ForEach-Object { [pscustomobject]@{ Sid = $_; IsAllow = $true; IsInherited = $false; AccessMask = 0x1F01FF } }) }
        }
        Mock Get-DirectoryContentViolations { @($world.ContentViolations) }
        Mock Remove-DirectoryTree { $world.Mutations.Add("rmdir $Path"); $world.Dirs.Remove($Path) }
        Mock Stop-WatcherService { $world.Mutations.Add('stop'); if ($world.Service) { $world.Service.State = 'Stopped' } }
        Mock Start-WatcherService { $world.Mutations.Add('start'); $world.Service.State = 'Running' }
        Mock Get-InstallFileChanges { @($world.FileChanges) }
        Mock Sync-InstallFiles { $world.Mutations.Add('copy'); $world.FileChanges = @(); $world.Installed = $true }
        Mock Test-InstallDirectoryPresent { $world.Installed }
        Mock Remove-InstallDirectory { $world.Mutations.Add("rminstall $Path"); $world.Installed = $false }
        Mock Test-SecretPresent { $world.Secrets.Contains((Get-NormalizedSecretName -Name $Name)) }
        Mock Write-StagedSecret { $world.Staged.Add((Get-NormalizedSecretName -Name $Name)) }
        Mock Remove-StagedSecrets { }
        Mock Invoke-SecretImportTask {
            $world.Mutations.Add("import $Kind $Account")
            foreach ($n in $world.Staged) { if (-not $world.Secrets.Contains($n)) { $world.Secrets.Add($n) } }
            $world.Staged.Clear()
            0
        }
        Mock Read-SecretValue { New-TestSecureString $TestSecretText }
    }

    function Invoke-DefaultInstall {
        param([hashtable]$Extra = @{})
        $p = @{
            ServiceName = 'SmbFileAuditMonitor'; PublishPath = 'C:\Deploy\watcher-publish'; Environment = 'Development'
            SubjectKeyHmac = (New-TestSecureString $TestSecretText); EventKeyHmac = (New-TestSecureString $TestSecretText)
        }
        foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
        Install-Watcher @p
    }
}

Describe 'Install-Watcher (Erstinstallation)' {
    BeforeEach {
        $world = New-World
        Register-WorldMocks
    }

    It 'bricht ohne Administratorrechte ab' {
        $world.Admin = $false
        { Invoke-DefaultInstall } | Should -Throw '*Administrator*'
        $world.Mutations | Should -HaveCount 0
    }

    It 'bricht ab, wenn die veröffentlichte exe fehlt' {
        Mock Test-PublishedExecutable { $false }
        { Invoke-DefaultInstall } | Should -Throw '*SmbFileAuditMonitor.WatcherService.exe*'
    }

    It 'legt den Dienst mit Autostart, Wiederherstellung und Umgebung an' {
        Invoke-DefaultInstall 6>$null
        $world.Service.PathName | Should -Be '"C:\Program Files\SmbFileAuditMonitor\Watcher\SmbFileAuditMonitor.WatcherService.exe"'
        $world.Mutations | Should -Contain 'sc failure SmbFileAuditMonitor reset= 86400 actions= restart/5000'
        $world.Mutations | Should -Contain 'sc failureflag SmbFileAuditMonitor 1'
        $world.Registry['HKLM:\SYSTEM\CurrentControlSet\Services\SmbFileAuditMonitor|Environment'] | Should -Be @('DOTNET_ENVIRONMENT=Development')
    }

    It 'setzt LongPathsEnabled und hebt die Stopp-Frist auf ShutdownDeadlineSeconds + 15 s an' {
        $world.Registry['HKLM:\SYSTEM\CurrentControlSet\Control|WaitToKillServiceTimeout'] = '5000'
        Invoke-DefaultInstall -Extra @{ ShutdownDeadlineSeconds = 30 } 6>$null
        $world.Registry['HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem|LongPathsEnabled'] | Should -Be 1
        $world.Registry['HKLM:\SYSTEM\CurrentControlSet\Control|WaitToKillServiceTimeout'] | Should -Be '45000'
    }

    It 'senkt eine bereits höhere Stopp-Frist nicht ab' {
        $world.Registry['HKLM:\SYSTEM\CurrentControlSet\Control|WaitToKillServiceTimeout'] = '120000'
        Invoke-DefaultInstall 6>$null
        $world.Registry['HKLM:\SYSTEM\CurrentControlSet\Control|WaitToKillServiceTimeout'] | Should -Be '120000'
    }

    It 'legt Basis-, Secret-, Daten- und Protokollverzeichnis mit restriktiver ACL an' {
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 6>$null
        foreach ($d in 'C:\ProgramData\SmbFileAuditMonitor', 'C:\ProgramData\SmbFileAuditMonitor\secrets',
            'C:\ProgramData\SmbFileAuditMonitor\Watcher', 'C:\ProgramData\SmbFileAuditMonitor\Watcher\logs') {
            $world.Dirs[$d] | Should -Not -BeNullOrEmpty
            @(Get-DirectoryAclViolations -Acl $world.Dirs[$d] -ServiceAccountSid $TestServiceSid) | Should -HaveCount 0
        }
    }

    It 'korrigiert ein zu offenes vorhandenes Verzeichnis' {
        $world.Dirs['C:\ProgramData\SmbFileAuditMonitor\secrets'] = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; AccessRulesProtected = $false; Aces = @() }
        Invoke-DefaultInstall 6>$null
        $world.Mutations | Should -Contain 'acl C:\ProgramData\SmbFileAuditMonitor\secrets'
    }

    It 'lehnt Daten- oder Protokollverzeichnisse außerhalb von %ProgramData%\SmbFileAuditMonitor ab' -TestCases @(
        @{ Extra = @{ DataDirectory = 'D:\Spool' } }, @{ Extra = @{ LogDirectory = 'C:\ProgramData\Fremd\logs' } }
    ) {
        { Invoke-DefaultInstall -Extra $Extra 6>$null } | Should -Throw '*ProgramData*'
        $world.Mutations | Should -HaveCount 0
    }

    It 'übernimmt abweichende Verzeichnisse und optionale Werte als Dienst-Umgebungsvariablen' {
        Invoke-DefaultInstall -Extra @{ DataDirectory = 'C:\ProgramData\SmbFileAuditMonitor\Daten'; DisplayName = 'FS01'
            ConnectionString = 'Server=sql;Database=FileAuditDb;Integrated Security=true' } 6>$null
        $envs = $world.Registry['HKLM:\SYSTEM\CurrentControlSet\Services\SmbFileAuditMonitor|Environment']
        $envs | Should -Contain 'Paths__DataDirectory=C:\ProgramData\SmbFileAuditMonitor\Daten'
        $envs | Should -Contain 'ServerIdentity__DisplayName=FS01'
        $world.Dirs['C:\ProgramData\SmbFileAuditMonitor\Daten\logs'] | Should -Not -BeNullOrEmpty
    }

    It 'nimmt ein Dienstkonto in „Event Log Readers“ auf und vergibt die Benutzerrechte' {
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 6>$null
        $world.Service.StartName | Should -Be 'DOMAENE\svc-watcher$'
        $world.Members['S-1-5-32-573'] | Should -Contain $TestServiceSid
        $world.Rights['SeSecurityPrivilege'] | Should -Contain $TestServiceSid
        $world.Rights['SeServiceLogonRight'] | Should -Contain $TestServiceSid
    }

    It 'vergibt dem Systemkonto weder Gruppe noch Rechte' {
        Invoke-DefaultInstall 6>$null
        $world.Members['S-1-5-32-573'] | Should -HaveCount 0
        $world.Mutations | Should -Not -Contain 'right SeSecurityPrivilege'
    }

    It 'legt alle Pflichtgeheimnisse über die Import-Aufgabe unter dem Dienstkonto an' {
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 6>$null
        $world.Secrets | Should -Contain 'privacy.subjectkeyhmac'
        $world.Secrets | Should -Contain 'privacy.eventkeyhmac'
        $world.Secrets | Should -Contain 'privacy.pendingidentitykey'
        $world.Secrets | Should -Not -Contain 'sql.password'
        Should -Invoke Invoke-SecretImportTask -Times 1 -ParameterFilter { $Kind -eq 'Gmsa' -and $Account -eq 'DOMAENE\svc-watcher$' }
        Should -Invoke Remove-StagedSecrets -Times 1
    }

    It 'gibt der Import-Aufgabe vorübergehend das Recht „Als Batchauftrag anmelden“ und entzieht es danach' {
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 6>$null
        ($world.Mutations | Where-Object { $_ -eq 'right SeBatchLogonRight' }) | Should -HaveCount 2
        $world.Rights['SeBatchLogonRight'] | Should -Not -Contain $TestServiceSid
    }

    It 'erzeugt den Schlüssel des Identitätspuffers zufällig mit 32 Byte' {
        Mock Write-StagedSecret { $world.Staged.Add((Get-NormalizedSecretName -Name $Name)); if ($Name -eq 'Privacy.PendingIdentityKey') { $global:SfamPendingLength = $Secret.Length } }
        Invoke-DefaultInstall 6>$null
        $global:SfamPendingLength | Should -Be 32
    }

    It 'fragt fehlende HMAC-Schlüssel ab' {
        Invoke-DefaultInstall -Extra @{ SubjectKeyHmac = $null; EventKeyHmac = $null } 6>$null
        Should -Invoke Read-SecretValue -Times 2
        $world.Secrets | Should -Contain 'privacy.subjectkeyhmac'
    }

    It 'verlangt für ein Benutzerkonto das Passwort als SecureString und setzt die Anmeldung' {
        $pw = New-TestSecureString 'Konto-Passwort-1'
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher'; ServiceAccountPassword = $pw } 6>$null
        Should -Invoke Set-ServiceLogon -Times 1 -ParameterFilter { $StartName -eq 'DOMAENE\svc-watcher' -and $Password -eq $pw }
        Should -Invoke Invoke-SecretImportTask -Times 1 -ParameterFilter { $Kind -eq 'User' -and $Password -eq $pw }
    }

    It 'schreibt das SQL-Passwort nur bei Angabe in den Store' {
        Invoke-DefaultInstall -Extra @{ SqlPassword = (New-TestSecureString 'sql-geheim') } 6>$null
        $world.Secrets | Should -Contain 'sql.password'
    }

    It 'startet den Dienst nur mit -StartService' {
        Invoke-DefaultInstall 6>$null
        $world.Service.State | Should -Be 'Stopped'
        Invoke-DefaultInstall -Extra @{ StartService = $true } 6>$null
        $world.Service.State | Should -Be 'Running'
    }

    It 'gibt keine Geheimnisse aus (alle Ströme)' {
        $output = Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher'; ServiceAccountPassword = (New-TestSecureString 'Konto-Passwort-1')
            SqlPassword = (New-TestSecureString 'sql-geheim') } *>&1 | Out-String
        $output | Should -Not -BeNullOrEmpty
        $output | Should -Not -Match ([regex]::Escape($TestSecretText))
        $output | Should -Not -Match 'Konto-Passwort-1'
        $output | Should -Not -Match 'sql-geheim'
    }
}

Describe 'Install-Watcher (Schutz vor Links und fremden Verzeichnissen)' {
    BeforeEach {
        $world = New-World
        Register-WorldMocks
    }

    It 'bricht ohne Änderung ab, wenn ein Verzeichnis der Kette ein Reparse-Point ist' -TestCases @(
        @{ P = 'C:\ProgramData' }, @{ P = 'C:\ProgramData\SmbFileAuditMonitor' }, @{ P = 'C:\ProgramData\SmbFileAuditMonitor\Watcher\logs' }
    ) {
        $world.Reparse = @($P)
        { Invoke-DefaultInstall 6>$null } | Should -Throw '*Reparse*'
        $world.Mutations | Should -HaveCount 0
    }

    It 'verweigert die Installation, wenn ein vorhandenes Verzeichnis anderen Schreib- oder Anlegerechte gibt' {
        $world.Dirs['C:\ProgramData\SmbFileAuditMonitor'] = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; AccessRulesProtected = $false
            Aces = @([pscustomobject]@{ Sid = 'S-1-5-32-545'; IsAllow = $true; IsInherited = $true; AccessMask = 0x6 }) }
        { Invoke-DefaultInstall 6>$null } | Should -Throw '*Schreib*'
        $world.Mutations | Should -HaveCount 0
    }

    It 'akzeptiert vorhandene Verzeichnisse mit reinen Leserechten anderer und korrigiert die ACL' {
        $world.Dirs['C:\ProgramData\SmbFileAuditMonitor'] = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; AccessRulesProtected = $false
            Aces = @([pscustomobject]@{ Sid = 'S-1-5-32-545'; IsAllow = $true; IsInherited = $true; AccessMask = 0x1200A9 }) }
        Invoke-DefaultInstall 6>$null
        $world.Mutations | Should -Contain 'acl C:\ProgramData\SmbFileAuditMonitor'
    }

    It 'verweigert die Installation, wenn der Inhalt eines vorhandenen Basisverzeichnisses unsicher ist' {
        $world.Dirs['C:\ProgramData\SmbFileAuditMonitor'] = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; AccessRulesProtected = $true; Aces = @() }
        $world.ContentViolations = @("'C:\ProgramData\SmbFileAuditMonitor\secrets\x' hat 2 harte Links.")
        { Invoke-DefaultInstall 6>$null } | Should -Throw '*harte Links*'
        $world.Mutations | Should -HaveCount 0
        Should -Invoke Get-DirectoryContentViolations -ParameterFilter { $Path -eq 'C:\ProgramData\SmbFileAuditMonitor' }
    }

    It 'verweigert die Installation, wenn ein vorhandenes Verzeichnis einem fremden Konto gehört' {
        $world.Dirs['C:\ProgramData\SmbFileAuditMonitor'] = [pscustomobject]@{ OwnerSid = 'S-1-5-32-545'; AccessRulesProtected = $true; Aces = @() }
        { Invoke-DefaultInstall 6>$null } | Should -Throw '*Besitzer*'
        $world.Mutations | Should -HaveCount 0
    }
}

Describe 'Install-Watcher (Sperren vor dem Freigeben, Issue #45)' {
    BeforeEach {
        $world = New-World
        Register-WorldMocks
        $gmsa = @{ ServiceAccount = 'DOMAENE\svc-watcher$' }
        $dirs = @('C:\ProgramData\SmbFileAuditMonitor', 'C:\ProgramData\SmbFileAuditMonitor\secrets',
            'C:\ProgramData\SmbFileAuditMonitor\Watcher', 'C:\ProgramData\SmbFileAuditMonitor\Watcher\logs')
    }

    It 'sperrt alle Verzeichnisse von oben nach unten und gibt dem Dienstkonto erst danach Rechte' {
        Invoke-DefaultInstall -Extra $gmsa 6>$null
        $locks = @($world.AclLog | Where-Object { $_ -notlike "*$TestServiceSid*" })
        $grants = @($world.AclLog | Where-Object { $_ -like "*$TestServiceSid*" })
        @($locks | ForEach-Object { ($_ -split '\|')[0] }) | Should -Be $dirs
        @($grants | ForEach-Object { ($_ -split '\|')[0] }) | Sort-Object | Should -Be ($dirs | Sort-Object)
        $world.AclLog.IndexOf($grants[0]) | Should -BeGreaterThan $world.AclLog.IndexOf($locks[-1])
    }

    It 'legt fehlende Verzeichnisse beim Sperren an, nicht beim Freigeben' {
        Invoke-DefaultInstall -Extra $gmsa 6>$null
        Should -Invoke Set-ProtectedDirectoryAcl -Times 4 -Exactly -ParameterFilter { $Create }
        Should -Invoke Set-ProtectedDirectoryAcl -Times 0 -ParameterFilter { $Create -and $Sids -contains $TestServiceSid }
    }

    It 'sperrt bei einer nötigen Änderung auch die bereits korrekten Vorfahren zuerst' {
        Invoke-DefaultInstall -Extra $gmsa 6>$null
        $world.Dirs.Remove('C:\ProgramData\SmbFileAuditMonitor\Watcher\logs')
        $world.AclLog.Clear()
        Invoke-DefaultInstall -Extra ($gmsa + @{ SubjectKeyHmac = $null; EventKeyHmac = $null }) 6>$null
        $world.AclLog[0] | Should -Be 'C:\ProgramData\SmbFileAuditMonitor|S-1-5-18,S-1-5-32-544'
        $world.AclLog | Should -Contain "C:\ProgramData\SmbFileAuditMonitor\Watcher\logs|S-1-5-18,S-1-5-32-544,$TestServiceSid"
    }

    It 'prüft Kette und Inhalt nach dem Sperren erneut und gibt bei Befund keine Rechte' {
        $world.AfterAcl = { param($p, $s) $world.ContentViolations = @("'$p\x' ist ein Reparse-Point (Symlink/Junction).") }
        { Invoke-DefaultInstall -Extra $gmsa 6>$null } | Should -Throw '*Reparse*'
        ($world.AclLog | Where-Object { $_ -like "*$TestServiceSid*" }) | Should -BeNullOrEmpty
        $world.Mutations | Should -Not -Contain 'copy'
    }

    It 'setzt für LocalSystem jedes Verzeichnis nur einmal' {
        Invoke-DefaultInstall 6>$null
        @($world.AclLog) | Should -HaveCount 4
    }
}

Describe 'Install-Watcher (Wiederholung, idempotent)' {
    BeforeEach {
        $world = New-World
        Register-WorldMocks
    }

    It 'ändert beim zweiten Lauf nichts' {
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$'; DisplayName = 'FS01' } 6>$null
        $world.Mutations.Clear()
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$'; DisplayName = 'FS01'; SubjectKeyHmac = $null; EventKeyHmac = $null } 6>$null
        $world.Mutations | Should -HaveCount 0
        Should -Invoke Read-SecretValue -Times 0
    }

    It 'ersetzt vorhandene HMAC-Schlüssel nur mit -ReplaceSecrets' {
        Invoke-DefaultInstall 6>$null
        $world.Mutations.Clear()
        Invoke-DefaultInstall 3>$null 6>$null
        $world.Mutations | Should -HaveCount 0
        Invoke-DefaultInstall -Extra @{ ReplaceSecrets = $true } 6>$null
        Should -Invoke Write-StagedSecret -ParameterFilter { $Name -eq 'Privacy.SubjectKeyHmac' } -Times 2 -Exactly
        Should -Invoke Write-StagedSecret -ParameterFilter { $Name -eq 'Privacy.PendingIdentityKey' } -Times 1 -Exactly
    }

    It 'stoppt einen laufenden Dienst vor dem Kopieren geänderter Dateien und startet ihn danach wieder' {
        Invoke-DefaultInstall -Extra @{ StartService = $true } 6>$null
        $world.Mutations.Clear()
        $world.FileChanges = @('SmbFileAuditMonitor.Shared.dll')
        Invoke-DefaultInstall -Extra @{ SubjectKeyHmac = $null; EventKeyHmac = $null } 6>$null
        @($world.Mutations) | Should -Be @('stop', 'copy', 'start')
    }

    It 'aktualisiert einen abweichenden Binärpfad und die Umgebung' {
        Invoke-DefaultInstall 6>$null
        $world.Service.PathName = '"C:\Alt\SmbFileAuditMonitor.WatcherService.exe"'
        $world.Mutations.Clear()
        Invoke-DefaultInstall -Extra @{ Environment = 'Production'; SubjectKeyHmac = $null; EventKeyHmac = $null } 6>$null
        ($world.Mutations | Where-Object { $_ -like 'sc config*' }) | Should -Not -BeNullOrEmpty
        $world.Registry['HKLM:\SYSTEM\CurrentControlSet\Services\SmbFileAuditMonitor|Environment'] | Should -Be @('DOTNET_ENVIRONMENT=Production')
    }
}

Describe 'Install-Watcher -WhatIf' {
    BeforeEach {
        $world = New-World
        Register-WorldMocks
    }

    It 'nimmt keine Änderungen vor' {
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$'; WhatIf = $true } 6>$null
        $world.Mutations | Should -HaveCount 0
        Should -Invoke Write-StagedSecret -Times 0
        Should -Invoke Invoke-SecretImportTask -Times 0
    }

    It 'fragt keine Geheimnisse oder Passwörter ab' {
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher'; SubjectKeyHmac = $null; EventKeyHmac = $null; WhatIf = $true } 6>$null
        Should -Invoke Read-SecretValue -Times 0
    }
}

Describe 'Uninstall-Watcher' {
    BeforeEach {
        $world = New-World
        Register-WorldMocks
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 6>$null
        $world.Mutations.Clear()
    }

    It 'entfernt Dienst, Gruppenmitgliedschaft und Rechte, behält Daten und Geheimnisse' {
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' 6>$null
        $world.Service | Should -BeNullOrEmpty
        $world.Members['S-1-5-32-573'] | Should -Not -Contain $TestServiceSid
        $world.Rights['SeSecurityPrivilege'] | Should -Not -Contain $TestServiceSid
        $world.Rights['SeServiceLogonRight'] | Should -Not -Contain $TestServiceSid
        $world.Mutations | Should -Contain 'stop'
        ($world.Mutations | Where-Object { $_ -like 'rmdir*' }) | Should -BeNullOrEmpty
    }

    It 'entfernt mit -PurgeData auch Daten-, Protokoll- und Secret-Verzeichnis' {
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData 6>$null
        $world.Mutations | Should -Contain 'rmdir C:\ProgramData\SmbFileAuditMonitor'
        $world.Mutations | Should -Contain 'rminstall C:\Program Files\SmbFileAuditMonitor\Watcher'
    }

    It 'prüft das Basisverzeichnis vor dem Sperren und bricht ohne Sperre ab' {
        $world.Dirs['C:\ProgramData\SmbFileAuditMonitor'].OwnerSid = 'S-1-5-32-545'
        { Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData 6>$null } | Should -Throw '*Besitzer*'
        ($world.Mutations | Where-Object { $_ -like 'lock*' -or $_ -like 'rmdir*' }) | Should -BeNullOrEmpty
    }

    It 'übergibt dem Löschen das Dienstkonto als zulässigen Besitzer' {
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData 6>$null
        Should -Invoke Remove-DirectoryTree -ParameterFilter { $AllowedOwnerSids -contains $TestServiceSid -and $AllowedOwnerSids -contains 'S-1-5-32-544' }
    }

    It 'verlangt ohne Dienst das Dienstkonto, dessen Rechte im Verzeichnis stehen' {
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' 6>$null
        { Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData 6>$null } | Should -Throw '*Schreib*'
        ($world.Mutations | Where-Object { $_ -like 'rmdir*' }) | Should -BeNullOrEmpty
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData -ServiceAccount 'DOMAENE\svc-watcher$' 6>$null
        $world.Mutations | Should -Contain 'rmdir C:\ProgramData\SmbFileAuditMonitor'
    }

    It 'sperrt das Basisverzeichnis vor dem Löschen und prüft danach Kette und ACL' {
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData 6>$null
        $lock = $world.Mutations.IndexOf('lock C:\ProgramData\SmbFileAuditMonitor')
        $rm = $world.Mutations.IndexOf('rmdir C:\ProgramData\SmbFileAuditMonitor')
        $lock | Should -BeGreaterOrEqual 0
        $rm | Should -BeGreaterThan $lock
    }

    It 'löscht nichts, wenn die ACL nach dem Sperren noch fremde Rechte enthält' {
        Mock Lock-DirectoryForDeletion { $world.Mutations.Add("lock $Path") }
        $world.Dirs['C:\ProgramData\SmbFileAuditMonitor'] = [pscustomobject]@{ OwnerSid = 'S-1-5-32-544'; AccessRulesProtected = $true
            Aces = @([pscustomobject]@{ Sid = 'S-1-5-32-545'; IsAllow = $true; IsInherited = $false; AccessMask = 0x1200A9 }) }
        { Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData 6>$null } | Should -Throw '*S-1-5-32-545*'
        ($world.Mutations | Where-Object { $_ -like 'rmdir*' }) | Should -BeNullOrEmpty
    }

    It 'löscht mit -PurgeData nichts, wenn %ProgramData% ein Reparse-Point ist' {
        $world.Reparse = @('C:\ProgramData')
        { Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData 6>$null } | Should -Throw '*Reparse*'
        ($world.Mutations | Where-Object { $_ -like 'rmdir*' }) | Should -BeNullOrEmpty
    }

    It 'ist bei fehlendem Dienst ohne Änderungen' {
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' 6>$null
        $world.Mutations.Clear()
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' 6>$null
        $world.Mutations | Should -HaveCount 0
    }

    It 'nimmt mit -WhatIf keine Änderungen vor' {
        Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' -PurgeData -WhatIf 6>$null
        $world.Mutations | Should -HaveCount 0
    }
}

Describe 'Test-DomainControllerRole' {
    It 'erkennt Rolle <Role> als Domänencontroller: <Expected>' -TestCases @(
        @{ Role = 0; Expected = $false }, @{ Role = 1; Expected = $false }, @{ Role = 2; Expected = $false }
        @{ Role = 3; Expected = $false }, @{ Role = 4; Expected = $true }, @{ Role = 5; Expected = $true }
    ) {
        Test-DomainControllerRole -DomainRole $Role | Should -Be $Expected
    }
}

Describe 'Install-Watcher auf Mitgliedsserver und Domänencontroller (Issue #46)' {
    BeforeAll {
        function Get-Warnings([scriptblock]$Action) {
            @(& $Action 3>&1 6>$null | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
        }
    }
    BeforeEach {
        $world = New-World
        Register-WorldMocks
    }

    It 'nutzt auf einem Mitgliedsserver die lokale Gruppe und nicht ADSI' {
        $warnings = Get-Warnings { Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } }
        $world.Mutations | Should -Contain "group+ $TestServiceSid"
        Should -Invoke Add-AdsiGroupMemberSid -Times 0
        Should -Invoke Get-DomainControllerPolicyLines -Times 0
        $warnings | Should -HaveCount 0
    }

    It 'nimmt das Dienstkonto auf einem Domänencontroller (Rolle <Role>) per ADSI mit dem per SID aufgelösten Namen auf' -TestCases @(
        @{ Role = 4 }, @{ Role = 5 }
    ) {
        $world.DomainRole = $Role
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 3>$null 6>$null
        $world.Members['S-1-5-32-573'] | Should -Contain $TestServiceSid
        $world.Mutations | Should -Contain "adsi+ Ereignisprotokollleser $TestServiceSid"
        Should -Invoke Resolve-SidName -ParameterFilter { $Sid -eq 'S-1-5-32-573' }
        Should -Invoke Add-LocalGroupMemberSid -Times 0
    }

    It 'nimmt auf einem Domänencontroller ein bereits enthaltenes Dienstkonto nicht erneut auf' {
        $world.DomainRole = 5
        $world.Members['S-1-5-32-573'] = @($TestServiceSid)
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 3>$null 6>$null
        Should -Invoke Add-AdsiGroupMemberSid -Times 0
    }

    It 'ändert auf einem Domänencontroller beim zweiten Lauf nichts' {
        $world.DomainRole = 5
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 3>$null 6>$null
        $world.Mutations.Clear()
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$'; SubjectKeyHmac = $null; EventKeyHmac = $null } 3>$null 6>$null
        $world.Mutations | Should -HaveCount 0
    }

    It 'warnt auf einem Domänencontroller, wenn die GPO ein Benutzerrecht ohne das Dienstkonto festlegt' {
        $world.DomainRole = 5
        $world.DcPolicy = @('[Privilege Rights]', 'SeSecurityPrivilege = *S-1-5-32-544', "SeServiceLogonRight = *$TestServiceSid")
        $warnings = Get-Warnings { Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } }
        $gpo = @($warnings | Where-Object { $_ -match 'Default Domain Controllers Policy' })
        @($gpo | Where-Object { $_ -match 'SeSecurityPrivilege' }) | Should -HaveCount 1
        @($gpo | Where-Object { $_ -match 'SeServiceLogonRight' }) | Should -HaveCount 0
    }

    It 'warnt auf einem Domänencontroller nicht, wenn die GPO das Dienstkonto für beide Rechte enthält' {
        $world.DomainRole = 5
        $world.DcPolicy = @('[Privilege Rights]', "SeSecurityPrivilege = *S-1-5-32-544,*$TestServiceSid", "SeServiceLogonRight = *$TestServiceSid")
        $warnings = Get-Warnings { Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } }
        @($warnings | Where-Object { $_ -match 'Default Domain Controllers Policy' }) | Should -HaveCount 0
    }

    It 'warnt auf einem Domänencontroller, wenn die GPO nicht gelesen werden kann' {
        $world.DomainRole = 5
        $world.DcPolicy = $null
        $warnings = Get-Warnings { Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } }
        @($warnings | Where-Object { $_ -match 'Default Domain Controllers Policy' -and $_ -match 'SeSecurityPrivilege' -and $_ -match 'SeServiceLogonRight' }) |
            Should -HaveCount 1
    }

    It 'meldet auf einem Domänencontroller mit GPO-Befund keinen stillen Erfolg' {
        $world.DomainRole = 5
        $world.DcPolicy = @('[Privilege Rights]', 'SeSecurityPrivilege = *S-1-5-32-544', 'SeServiceLogonRight = *S-1-5-32-544')
        Mock Write-InstallStep { $world.Mutations.Add("step $Message") }
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 3>$null
        $last = @($world.Mutations | Where-Object { $_ -like 'step *' })[-1]
        $last | Should -Match 'Default Domain Controllers Policy'
    }

    It 'weist auf einem Domänencontroller auf die domänenweite Wirkung der Mitgliedschaft hin' {
        $world.DomainRole = 5
        $world.DcPolicy = @('[Privilege Rights]', "SeSecurityPrivilege = *$TestServiceSid", "SeServiceLogonRight = *$TestServiceSid")
        $warnings = Get-Warnings { Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } }
        @($warnings | Where-Object { $_ -match 'domänenweit' }) | Should -HaveCount 1
    }

    It 'prüft für LocalSystem auf einem Domänencontroller weder Gruppe noch GPO' {
        $world.DomainRole = 5
        $warnings = Get-Warnings { Invoke-DefaultInstall }
        Should -Invoke Get-AdsiGroupMemberSids -Times 0
        Should -Invoke Get-DomainControllerPolicyLines -Times 0
        $warnings | Should -HaveCount 0
    }

    It 'entfernt das Dienstkonto auf einem Domänencontroller per ADSI und warnt bei GPO-Einträgen' {
        $world.DomainRole = 5
        Invoke-DefaultInstall -Extra @{ ServiceAccount = 'DOMAENE\svc-watcher$' } 3>$null 6>$null
        $world.DcPolicy = @('[Privilege Rights]', "SeSecurityPrivilege = *S-1-5-32-544,*$TestServiceSid", 'SeServiceLogonRight = *S-1-5-32-544')
        $world.Mutations.Clear()
        $warnings = Get-Warnings { Uninstall-Watcher -ServiceName 'SmbFileAuditMonitor' }
        $world.Mutations | Should -Contain "adsi- Ereignisprotokollleser $TestServiceSid"
        $world.Members['S-1-5-32-573'] | Should -Not -Contain $TestServiceSid
        Should -Invoke Remove-LocalGroupMemberSid -Times 0
        @($warnings | Where-Object { $_ -match 'Default Domain Controllers Policy' -and $_ -match 'SeSecurityPrivilege' }) | Should -HaveCount 1
    }
}

Describe 'Test-FailureActions' {
    It 'erkennt restart/5000 mit Rücksetzung nach einem Tag' {
        $bytes = [byte[]](0x80, 0x51, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x14, 0, 0, 0, 1, 0, 0, 0, 0x88, 0x13, 0, 0)
        Test-FailureActions -Bytes $bytes | Should -BeTrue
    }
    It 'lehnt fehlende oder andere Aktionen ab' {
        Test-FailureActions -Bytes $null | Should -BeFalse
        $bytes = [byte[]](0x80, 0x51, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        Test-FailureActions -Bytes $bytes | Should -BeFalse
    }
}
