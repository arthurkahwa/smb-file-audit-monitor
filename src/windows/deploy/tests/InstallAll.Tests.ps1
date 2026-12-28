# Pester-5-Tests: Gesamtinstaller install-all.ps1 (Manifest, Rollen des Hosts, Schlüsselentscheidungen).

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install-all.ps1')

    $script:TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('sfam-installall-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:TempDir | Out-Null

    $script:Valid = @'
@{
    Name        = 'beispiel.test'
    Environment = 'Production'
    Sql = @{ Server = 'sql.beispiel.test,1433'; Database = 'FileAuditDb'; TrustServerCertificate = $false }
    Accounts = @{ WebAppGmsa = 'sfam-web' }
    WebApp = @{
        ComputerName = 'WEB1'; HostName = 'audit.beispiel.test'; HttpsPort = 443; CertificateTemplate = 'WebServer'
        SiteName = 'SmbFileAuditMonitor'; InstallPath = 'C:\inetpub\SmbFileAuditMonitor'; DigestStorageTarget = '\\FS1\digests'
    }
    FileServers = @(
        @{ ComputerName = 'FS1'; DisplayName = 'Dateiserver 1'; WatcherGmsa = 'sfam-w-fs1'; Shares = @('daten', 'projekte'); EnableFileShareAuditing = $false }
    )
}
'@
    function New-Manifest([string]$Text) {
        $p = Join-Path $script:TempDir ([guid]::NewGuid().ToString('N') + '.psd1')
        Set-Content -LiteralPath $p -Value $Text -Encoding UTF8
        return $p
    }
}

AfterAll { Remove-Item -LiteralPath $script:TempDir -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Read-DeploymentManifest' {
    It 'liest ein gültiges Manifest und ergänzt Standardwerte' {
        $m = Read-DeploymentManifest -Path (New-Manifest $script:Valid)
        $m.Sql.Server | Should -Be 'sql.beispiel.test,1433'
        $m.WebApp.AppPoolName | Should -Be 'SmbFileAuditMonitor'
        $m.LogDirectory | Should -Be ''
        @($m.FileServers).Count | Should -Be 1
        @($m.FileServers[0].Shares).Count | Should -Be 2
    }

    It 'lehnt Geheimnisse im Manifest ab' {
        $t = $script:Valid -replace "Database = 'FileAuditDb';", "Database = 'FileAuditDb'; Password = 'x';"
        { Read-DeploymentManifest -Path (New-Manifest $t) } | Should -Throw '*Geheimnis*'
    }

    It 'lehnt unbekannte Schlüssel ab' {
        $t = $script:Valid -replace "Name        = 'beispiel.test'", "Name = 'beispiel.test'; Unbekannt = 1"
        { Read-DeploymentManifest -Path (New-Manifest $t) } | Should -Throw '*Unbekannt*'
    }

    It 'verlangt die Pflichtwerte' {
        $t = $script:Valid -replace "HostName = 'audit.beispiel.test'; ", ''
        { Read-DeploymentManifest -Path (New-Manifest $t) } | Should -Throw '*WebApp.HostName*'
    }

    It 'lehnt Verbindungsparameter in Sql.Server ab' {
        $t = $script:Valid -replace "Server = 'sql.beispiel.test,1433'", "Server = 'sql;Integrated Security=False'"
        { Read-DeploymentManifest -Path (New-Manifest $t) } | Should -Throw
    }

    It 'verlangt je Dateiserver ein eigenes Watcher-gMSA' {
        $t = $script:Valid -replace "WatcherGmsa = 'sfam-w-fs1'; ", ''
        { Read-DeploymentManifest -Path (New-Manifest $t) } | Should -Throw '*WatcherGmsa*'
    }

    It 'lehnt ein Watcher-gMSA ab, das mehrere Dateiserver teilen' {
        $t = $script:Valid -replace 'EnableFileShareAuditing = \$false \}', 'EnableFileShareAuditing = $false }, @{ ComputerName = ''FS2''; WatcherGmsa = ''sfam-w-fs1''; Shares = @(''x'') }'
        { Read-DeploymentManifest -Path (New-Manifest $t) } | Should -Throw '*sfam-w-fs1*'
    }

    It 'lehnt ein Watcher-gMSA ab, das dem Web-App-gMSA entspricht' {
        $t = $script:Valid -replace "WatcherGmsa = 'sfam-w-fs1'", "WatcherGmsa = 'sfam-web'"
        { Read-DeploymentManifest -Path (New-Manifest $t) } | Should -Throw '*sfam-web*'
    }

    It 'verlangt die Umgebung Production oder Development' {
        $t = $script:Valid -replace "Environment = 'Production'", "Environment = 'Irgendwas'"
        { Read-DeploymentManifest -Path (New-Manifest $t) } | Should -Throw '*Environment*'
    }
}

Describe 'Get-HostRoles' {
    BeforeAll { $script:M = Read-DeploymentManifest -Path (New-Manifest $script:Valid) }

    It 'erkennt den Web-Host' {
        $r = Get-HostRoles -Manifest $script:M -ComputerName 'web1'
        $r.WebApp | Should -BeTrue
        $r.FileServer | Should -BeNullOrEmpty
    }

    It 'erkennt den Dateiserver' {
        $r = Get-HostRoles -Manifest $script:M -ComputerName 'FS1'
        $r.WebApp | Should -BeFalse
        $r.FileServer.DisplayName | Should -Be 'Dateiserver 1'
    }

    It 'bricht ab, wenn der Host im Manifest nicht vorkommt' {
        { Get-HostRoles -Manifest $script:M -ComputerName 'ANDERER' } | Should -Throw '*ANDERER*'
    }
}

Describe 'Get-WebAppPublicUrl' {
    It 'lässt den Standardport weg' {
        $m = Read-DeploymentManifest -Path (New-Manifest $script:Valid)
        Get-WebAppPublicUrl -Manifest $m | Should -Be 'https://audit.beispiel.test/'
        $m.WebApp.HttpsPort = 8443
        Get-WebAppPublicUrl -Manifest $m | Should -Be 'https://audit.beispiel.test:8443/'
    }
}

Describe 'Kit-Prüfsummen (letzter geprüfter Stand)' {
    BeforeEach {
        $script:Kit = Join-Path $script:TempDir ('kit-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $script:Kit 'webapp' 'sub') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $script:Kit 'webapp' 'a.dll') -Value 'A'
        Set-Content -LiteralPath (Join-Path $script:Kit 'webapp' 'sub' 'b.json') -Value 'B'
    }

    It 'erfasst alle Dateien mit relativem Pfad und SHA-256' {
        $m = New-KitHashManifest -Root $script:Kit
        @($m).Count | Should -Be 2
        @($m | ForEach-Object { $_.Path }) | Should -Contain ('webapp' + [IO.Path]::DirectorySeparatorChar + 'a.dll')
        $m[0].Sha256 | Should -Match '^[0-9A-F]{64}$'
    }

    It 'meldet keine Abweichung für einen unveränderten Stand' {
        $m = New-KitHashManifest -Root $script:Kit
        @(Test-KitHashManifest -Root $script:Kit -Manifest $m).Count | Should -Be 0
    }

    It 'meldet veränderte, fehlende und untergeschobene Dateien' {
        $m = New-KitHashManifest -Root $script:Kit
        Set-Content -LiteralPath (Join-Path $script:Kit 'webapp' 'a.dll') -Value 'manipuliert'
        Remove-Item -LiteralPath (Join-Path $script:Kit 'webapp' 'sub' 'b.json')
        Set-Content -LiteralPath (Join-Path $script:Kit 'webapp' 'fremd.dll') -Value 'X'
        @(Test-KitHashManifest -Root $script:Kit -Manifest $m).Count | Should -Be 3
    }

    It 'lehnt Pfade außerhalb des Kits im Manifest ab' {
        $bad = @([pscustomobject]@{ Path = ('..' + [IO.Path]::DirectorySeparatorChar + 'x.dll'); Sha256 = ('0' * 64) })
        { Test-KitHashManifest -Root $script:Kit -Manifest $bad } | Should -Throw
    }
}

Describe 'Get-UntrustedDirectoryProblems' {
    BeforeAll {
        function New-Dir([string]$Owner = 'S-1-5-32-544', [bool]$Reparse = $false, [object[]]$Rules = @()) {
            [pscustomobject]@{ Path = 'C:\x'; OwnerSid = $Owner; IsReparsePoint = $Reparse; Rules = $Rules }
        }
        function New-Ace([string]$Sid, [string]$Rights = 'FullControl', [string]$Type = 'Allow') {
            [pscustomobject]@{ Sid = $Sid; Rights = [System.Security.AccessControl.FileSystemRights]$Rights; Type = $Type }
        }
    }

    It 'akzeptiert ein Verzeichnis nur für SYSTEM und Administratoren (Lesen für andere erlaubt)' {
        @(Get-UntrustedDirectoryProblems -Directory (New-Dir -Rules @((New-Ace 'S-1-5-18'), (New-Ace 'S-1-5-32-544'), (New-Ace 'S-1-5-32-545' 'ReadAndExecute')))).Count | Should -Be 0
    }

    It 'meldet Reparse-Points, fremde Besitzer und Schreibrechte anderer Konten' {
        @(Get-UntrustedDirectoryProblems -Directory (New-Dir -Reparse $true)).Count | Should -Be 1
        @(Get-UntrustedDirectoryProblems -Directory (New-Dir -Owner 'S-1-5-21-1-2-3-1001')).Count | Should -Be 1
        @(Get-UntrustedDirectoryProblems -Directory (New-Dir -Rules @(New-Ace 'S-1-5-11' 'Modify'))).Count | Should -Be 1
        @(Get-UntrustedDirectoryProblems -Directory (New-Dir -Rules @(New-Ace 'S-1-5-11' 'CreateFiles'))).Count | Should -Be 1
    }

    It 'ignoriert Verweigerungen' {
        @(Get-UntrustedDirectoryProblems -Directory (New-Dir -Rules @(New-Ace 'S-1-1-0' 'FullControl' 'Deny'))).Count | Should -Be 0
    }
}

Describe 'Get-WatcherKeyDecision' {
    It 'erzeugt Schlüssel nur für den ersten Watcher der Umgebung' {
        Get-WatcherKeyDecision -KeysPresent $false -OtherWatchersWithHeartbeat 0 | Should -Be 'Generate'
    }

    It 'behält vorhandene Schlüssel' {
        Get-WatcherKeyDecision -KeysPresent $true -OtherWatchersWithHeartbeat 3 | Should -Be 'Keep'
    }

    It 'verweigert neue Schlüssel, wenn andere Watcher schon Pseudonyme erzeugen' {
        Get-WatcherKeyDecision -KeysPresent $false -OtherWatchersWithHeartbeat 1 | Should -Be 'Refuse'
    }
}

Describe 'New-RandomBase64Key' {
    It 'liefert 32 zufällige Byte als Base64-SecureString' {
        $a = [System.Net.NetworkCredential]::new('', (New-RandomBase64Key)).Password
        $b = [System.Net.NetworkCredential]::new('', (New-RandomBase64Key)).Password
        [Convert]::FromBase64String($a).Length | Should -Be 32
        $a | Should -Not -Be $b
    }
}

Describe 'Get-RequiredIisFeatures (#82)' {
    It 'enthält das IIS-Feature WebSocket-Protokoll für den SignalR-Live-Feed' {
        Get-RequiredIisFeatures | Should -Contain 'Web-WebSockets'
    }
    It 'enthält weiterhin Server, Windows-Authentifizierung und Verwaltungskonsole' {
        Get-RequiredIisFeatures | Should -Contain 'Web-Server'
        Get-RequiredIisFeatures | Should -Contain 'Web-Windows-Auth'
        Get-RequiredIisFeatures | Should -Contain 'Web-Mgmt-Console'
    }
}

Describe 'Test-NegotiateOffersWebSockets (#82)' {
    It 'erkennt WebSockets in der Negotiate-Antwort (SignalR v1)' {
        $json = '{"negotiateVersion":1,"connectionId":"a","connectionToken":"b","availableTransports":[{"transport":"WebSockets","transferFormats":["Text","Binary"]},{"transport":"ServerSentEvents","transferFormats":["Text"]},{"transport":"LongPolling","transferFormats":["Text","Binary"]}]}'
        Test-NegotiateOffersWebSockets -Json $json | Should -BeTrue
    }
    It 'meldet false, wenn nur Fallback-Transporte angeboten werden' {
        $json = '{"connectionId":"a","availableTransports":[{"transport":"ServerSentEvents","transferFormats":["Text"]},{"transport":"LongPolling","transferFormats":["Text","Binary"]}]}'
        Test-NegotiateOffersWebSockets -Json $json | Should -BeFalse
    }
    It 'meldet false bei ungültigem JSON' {
        Test-NegotiateOffersWebSockets -Json 'kein json' | Should -BeFalse
    }
}
