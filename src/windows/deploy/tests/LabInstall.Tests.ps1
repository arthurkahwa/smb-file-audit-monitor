# Pester-5-Tests: einmaliger Lab-Installer install-lab.ps1 (Manifest, Nachfragen, Parameter für install-service.ps1)

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install-lab.ps1')

    function New-TestSecureString([string]$Text) {
        $s = New-Object System.Security.SecureString
        foreach ($c in $Text.ToCharArray()) { $s.AppendChar($c) }
        $s.MakeReadOnly()
        return $s
    }
    function ConvertTo-PlainText([System.Security.SecureString]$Value) {
        return [System.Net.NetworkCredential]::new('', $Value).Password
    }

    $script:TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('sfam-labinstall-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:TempDir | Out-Null

    function New-TestManifest([string]$Content) {
        $p = Join-Path $script:TempDir ([guid]::NewGuid().ToString('N') + '.psd1')
        Set-Content -LiteralPath $p -Value $Content -Encoding UTF8
        return $p
    }

    function New-TestSettings([hashtable]$Override = @{}) {
        $s = @{
            ServiceAccount         = 'BEISPIEL\svc-watcher'
            SqlServer              = 'sql.example.test,1433'
            Database               = 'FileAuditDb'
            SqlLogin               = 'sfam_watcher'
            Environment            = 'Development'
            TrustServerCertificate = $false
            PublishPath            = 'watcher'
            StartService           = $true
            GenerateHmacKeys       = $true
        }
        foreach ($k in $Override.Keys) { $s[$k] = $Override[$k] }
        return $s
    }
}

AfterAll {
    if (Test-Path -LiteralPath $script:TempDir) { Remove-Item -LiteralPath $script:TempDir -Recurse -Force }
}

Describe 'Read-LabManifest' {
    It 'liefert eine leere Tabelle, wenn das Manifest fehlt' {
        $m = Read-LabManifest -Path (Join-Path $script:TempDir 'fehlt.psd1')
        $m | Should -BeOfType [hashtable]
        $m.Count | Should -Be 0
    }

    It 'liest die Werte aus dem Manifest' {
        $p = New-TestManifest "@{ ServiceAccount = 'BEISPIEL\svc-watcher'; SqlServer = 'sql.example.test,1433'; TrustServerCertificate = `$true }"
        $m = Read-LabManifest -Path $p
        $m.ServiceAccount | Should -Be 'BEISPIEL\svc-watcher'
        $m.SqlServer | Should -Be 'sql.example.test,1433'
        $m.TrustServerCertificate | Should -BeTrue
    }

    It 'lehnt Geheimnisse im Manifest ab (<Key>)' -TestCases @(
        @{ Key = 'SqlPassword' }, @{ Key = 'ServiceAccountPassword' }, @{ Key = 'SubjectKeyHmac' }, @{ Key = 'EventKeyHmac' }, @{ Key = 'Kennwort' }
    ) {
        param($Key)
        $p = New-TestManifest "@{ $Key = 'x' }"
        { Read-LabManifest -Path $p } | Should -Throw '*Geheimnis*'
    }

    It 'lehnt unbekannte Schlüssel ab (Tippfehler)' {
        $p = New-TestManifest "@{ SqlSever = 'x' }"
        { Read-LabManifest -Path $p } | Should -Throw '*SqlSever*'
    }
}

Describe 'Resolve-LabSettings' {
    It 'setzt Standardwerte für nicht angegebene optionale Werte' {
        Mock Read-LabValue { throw 'keine Nachfrage erwartet' }
        $s = Resolve-LabSettings -Manifest @{ ServiceAccount = 'BEISPIEL\svc-watcher'; SqlServer = 'sql.example.test,1433' }
        $s.Database | Should -Be 'FileAuditDb'
        $s.SqlLogin | Should -Be 'sfam_watcher'
        $s.Environment | Should -Be 'Development'
        $s.TrustServerCertificate | Should -BeFalse
        $s.PublishPath | Should -Be 'watcher'
        $s.StartService | Should -BeTrue
        $s.GenerateHmacKeys | Should -BeTrue
    }

    It 'übernimmt Werte aus dem Manifest statt der Standardwerte' {
        Mock Read-LabValue { throw 'keine Nachfrage erwartet' }
        $s = Resolve-LabSettings -Manifest @{ ServiceAccount = 'LocalSystem'; SqlServer = 's,1'; Database = 'TestDb'; StartService = $false }
        $s.Database | Should -Be 'TestDb'
        $s.StartService | Should -BeFalse
    }

    It 'fragt fehlende Pflichtwerte nach' {
        Mock Read-LabValue { "eingabe-$Name" }
        $s = Resolve-LabSettings -Manifest @{}
        $s.ServiceAccount | Should -Be 'eingabe-ServiceAccount'
        $s.SqlServer | Should -Be 'eingabe-SqlServer'
        Should -Invoke Read-LabValue -Times 2 -Exactly
    }

    It 'fragt nur nach, was fehlt' {
        Mock Read-LabValue { 'sql.example.test,1433' }
        $null = Resolve-LabSettings -Manifest @{ ServiceAccount = 'LocalSystem' }
        Should -Invoke Read-LabValue -Times 1 -Exactly -ParameterFilter { $Name -eq 'SqlServer' }
    }

    It 'bricht bei leerer Eingabe ab' {
        Mock Read-LabValue { '' }
        { Resolve-LabSettings -Manifest @{} } | Should -Throw '*ServiceAccount*'
    }
}

Describe 'New-LabConnectionString' {
    It 'setzt Server, Datenbank, Login und Verschlüsselung' {
        New-LabConnectionString -Settings (New-TestSettings) |
            Should -BeExactly 'Server=sql.example.test,1433;Database=FileAuditDb;User ID=sfam_watcher;Encrypt=True;TrustServerCertificate=False'
    }

    It 'vertraut dem Serverzertifikat nur auf Wunsch' {
        New-LabConnectionString -Settings (New-TestSettings @{ TrustServerCertificate = $true }) |
            Should -Match ';TrustServerCertificate=True$'
    }

    It 'lehnt Steuerzeichen der Verbindungszeichenfolge in Werten ab (<Value>)' -TestCases @(
        @{ Value = 'sql;Database=master' }, @{ Value = 'a=b' }, @{ Value = '' }
    ) {
        param($Value)
        { New-LabConnectionString -Settings (New-TestSettings @{ SqlServer = $Value }) } | Should -Throw
    }
}

Describe 'New-RandomHmacKey' {
    It 'liefert 32 zufällige Byte als Base64 in einem SecureString' {
        $k = New-RandomHmacKey
        $k | Should -BeOfType [System.Security.SecureString]
        [Convert]::FromBase64String((ConvertTo-PlainText $k)).Length | Should -Be 32
    }

    It 'liefert bei jedem Aufruf einen anderen Schlüssel' {
        (ConvertTo-PlainText (New-RandomHmacKey)) | Should -Not -Be (ConvertTo-PlainText (New-RandomHmacKey))
    }
}

Describe 'Get-LabInstallParameters' {
    BeforeEach {
        Mock Read-LabSecret { New-TestSecureString "geheim-$Name" }
    }

    It 'fragt Dienstkonto- und SQL-Passwort ab' {
        $p = Get-LabInstallParameters -Settings (New-TestSettings) -ScriptRoot $script:TempDir
        (ConvertTo-PlainText $p.ServiceAccountPassword) | Should -Be 'geheim-ServiceAccountPassword'
        (ConvertTo-PlainText $p.SqlPassword) | Should -Be 'geheim-SqlPassword'
        Should -Invoke Read-LabSecret -Times 2 -Exactly
    }

    It 'fragt für <Account> kein Dienstkonto-Passwort ab' -TestCases @(
        @{ Account = 'LocalSystem' }, @{ Account = 'BEISPIEL\gmsa-watcher$' }
    ) {
        param($Account)
        $p = Get-LabInstallParameters -Settings (New-TestSettings @{ ServiceAccount = $Account }) -ScriptRoot $script:TempDir
        $p.ContainsKey('ServiceAccountPassword') | Should -BeFalse
        Should -Invoke Read-LabSecret -Times 1 -Exactly -ParameterFilter { $Name -eq 'SqlPassword' }
    }

    It 'erzeugt verschiedene HMAC-Schlüssel, wenn GenerateHmacKeys gesetzt ist' {
        $p = Get-LabInstallParameters -Settings (New-TestSettings) -ScriptRoot $script:TempDir
        $p.SubjectKeyHmac | Should -BeOfType [System.Security.SecureString]
        (ConvertTo-PlainText $p.SubjectKeyHmac) | Should -Not -Be (ConvertTo-PlainText $p.EventKeyHmac)
        Should -Invoke Read-LabSecret -Times 0 -Exactly -ParameterFilter { $Name -like '*Hmac' }
    }

    It 'fragt die HMAC-Schlüssel ab, wenn GenerateHmacKeys aus ist' {
        $p = Get-LabInstallParameters -Settings (New-TestSettings @{ GenerateHmacKeys = $false }) -ScriptRoot $script:TempDir
        (ConvertTo-PlainText $p.SubjectKeyHmac) | Should -Be 'geheim-SubjectKeyHmac'
        (ConvertTo-PlainText $p.EventKeyHmac) | Should -Be 'geheim-EventKeyHmac'
    }

    It 'übergibt Veröffentlichungspfad, Umgebung, Dienstkonto, Verbindung und Dienststart' {
        $p = Get-LabInstallParameters -Settings (New-TestSettings) -ScriptRoot $script:TempDir
        $p.PublishPath | Should -Be ([System.IO.Path]::Combine($script:TempDir, 'watcher'))
        $p.Environment | Should -Be 'Development'
        $p.ServiceAccount | Should -Be 'BEISPIEL\svc-watcher'
        $p.ConnectionString | Should -Match '^Server=sql\.example\.test,1433;'
        $p.StartService | Should -BeTrue
    }

    It 'behält einen absoluten Veröffentlichungspfad bei' {
        $abs = Join-Path $script:TempDir 'publish'
        $p = Get-LabInstallParameters -Settings (New-TestSettings @{ PublishPath = $abs }) -ScriptRoot (Join-Path $script:TempDir 'anderswo')
        $p.PublishPath | Should -Be $abs
    }

    It 'lässt StartService weg, wenn der Dienst nicht gestartet werden soll' {
        $p = Get-LabInstallParameters -Settings (New-TestSettings @{ StartService = $false }) -ScriptRoot $script:TempDir
        $p.ContainsKey('StartService') | Should -BeFalse
    }
}

Describe 'Invoke-LabInstall' {
    BeforeAll {
        $script:FakeInstaller = Join-Path $script:TempDir 'install-service.ps1'
        Set-Content -LiteralPath $script:FakeInstaller -Encoding UTF8 -Value @'
[CmdletBinding(SupportsShouldProcess = $true)]
param([string]$PublishPath, [string]$Environment, [string]$ServiceAccount, [securestring]$SqlPassword, [switch]$StartService, [string]$Fail)
$global:SfamFakeInstallerCall = @{ Bound = $PSBoundParameters; WhatIf = [bool]$WhatIfPreference }
if ($Fail) { exit 1 }
'@
    }

    BeforeEach { $global:SfamFakeInstallerCall = $null }
    AfterAll { Remove-Variable -Name SfamFakeInstallerCall -Scope Global -ErrorAction SilentlyContinue }

    It 'ruft install-service.ps1 mit den Parametern auf' {
        Invoke-LabInstall -InstallScript $script:FakeInstaller -Parameters @{ PublishPath = 'p'; Environment = 'Development'; StartService = $true }
        $global:SfamFakeInstallerCall.Bound['PublishPath'] | Should -Be 'p'
        $global:SfamFakeInstallerCall.Bound['StartService'] | Should -BeTrue
        $global:SfamFakeInstallerCall.WhatIf | Should -BeFalse
    }

    It 'reicht -WhatIf durch' {
        Invoke-LabInstall -InstallScript $script:FakeInstaller -Parameters @{ PublishPath = 'p' } -WhatIf
        $global:SfamFakeInstallerCall.WhatIf | Should -BeTrue
    }

    It 'meldet einen Fehler von install-service.ps1' {
        { Invoke-LabInstall -InstallScript $script:FakeInstaller -Parameters @{ Fail = 'ja' } } | Should -Throw '*install-service.ps1*'
    }

    It 'meldet ein fehlendes install-service.ps1' {
        { Invoke-LabInstall -InstallScript (Join-Path $script:TempDir 'fehlt.ps1') -Parameters @{} } | Should -Throw '*nicht gefunden*'
    }
}
