# Pester-5-Tests: Übergabe der Geheimnisse an das Dienstkonto (Staging, Import-Aufgabe), DPAPI gemockt

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install-service.ps1')

    # Ersatz für DPAPI: kennzeichnet Bereich und Entropie, damit die Tests die Verkettung prüfen können
    function Get-FakeBlob([byte[]]$Data, [byte[]]$Entropy, [string]$Scope) {
        $prefix = [System.Text.Encoding]::UTF8.GetBytes("$Scope|" + [Convert]::ToBase64String($Entropy) + '|')
        $reversed = $Data.Clone(); [Array]::Reverse($reversed)
        return , [byte[]]($prefix + $reversed)
    }
    function Read-FakeBlob([byte[]]$Blob, [byte[]]$Entropy, [string]$Scope) {
        $prefix = [System.Text.Encoding]::UTF8.GetBytes("$Scope|" + [Convert]::ToBase64String($Entropy) + '|')
        if ($Blob.Length -lt $prefix.Length) { throw 'falscher Blob' }
        $head = [byte[]]$Blob[0..($prefix.Length - 1)]
        if ([Convert]::ToBase64String($head) -ne [Convert]::ToBase64String($prefix)) { throw 'falscher Bereich oder Entropie' }
        $data = [byte[]]$Blob[$prefix.Length..($Blob.Length - 1)]
        [Array]::Reverse($data)
        return , $data
    }
}

Describe 'Write-StagedSecret und Import-StagedSecrets' {
    BeforeEach {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        Mock Protect-DpapiBytes { Get-FakeBlob $Data $Entropy $Scope }
        Mock Unprotect-DpapiBytes { Read-FakeBlob $Blob $Entropy $Scope }
        $secret = [System.Text.Encoding]::UTF8.GetBytes('GEHEIMNIS-0123456789-abcdefghijklmnop')
    }

    It 'legt eine maschinengeschützte Staging-Datei an' {
        Write-StagedSecret -Directory $dir -Name 'Privacy.SubjectKeyHmac' -Secret $secret
        $file = Join-Path $dir 'privacy.subjectkeyhmac.staging'
        Test-Path $file | Should -BeTrue
        Should -Invoke Protect-DpapiBytes -Times 1 -ParameterFilter { $Scope -eq 'LocalMachine' }
    }

    It 'wandelt Staging-Dateien in CurrentUser-Blobs im Store-Format um und entfernt sie' {
        Write-StagedSecret -Directory $dir -Name 'Privacy.SubjectKeyHmac' -Secret $secret
        Import-StagedSecrets -Directory $dir

        Test-Path (Join-Path $dir 'privacy.subjectkeyhmac.staging') | Should -BeFalse
        $blob = [System.IO.File]::ReadAllBytes((Join-Path $dir 'privacy.subjectkeyhmac.secret'))
        $payload = Read-FakeBlob $blob (Get-SecretEntropy -Name 'Privacy.SubjectKeyHmac') 'CurrentUser'
        $expected = ConvertTo-SecretPayload -Secret $secret
        [Convert]::ToBase64String($payload) | Should -Be ([Convert]::ToBase64String($expected))
    }

    It 'ersetzt ein vorhandenes Geheimnis atomar und hinterlässt keine temporären Dateien' {
        [System.IO.File]::WriteAllBytes((Join-Path $dir 'sql.password.secret'), [byte[]](1, 2, 3))
        Write-StagedSecret -Directory $dir -Name 'Sql.Password' -Secret $secret
        Import-StagedSecrets -Directory $dir
        @(Get-ChildItem $dir -Name) | Should -Be @('sql.password.secret')
    }

    It 'schreibt den Klartext in keine Datei' {
        Write-StagedSecret -Directory $dir -Name 'Privacy.EventKeyHmac' -Secret $secret
        Import-StagedSecrets -Directory $dir
        $needle = [Convert]::ToBase64String($secret)
        foreach ($f in Get-ChildItem $dir -File) {
            $content = [System.IO.File]::ReadAllBytes($f.FullName)
            [System.Text.Encoding]::UTF8.GetString($content) | Should -Not -Match 'GEHEIMNIS'
            [Convert]::ToBase64String($content) | Should -Not -Match ([regex]::Escape($needle))
        }
    }

    It 'meldet einen Fehler, wenn eine Staging-Datei nicht entschlüsselt werden kann, und entfernt sie trotzdem' {
        [System.IO.File]::WriteAllBytes((Join-Path $dir 'privacy.eventkeyhmac.staging'), [byte[]](9, 9))
        { Import-StagedSecrets -Directory $dir } | Should -Throw '*privacy.eventkeyhmac*'
        Test-Path (Join-Path $dir 'privacy.eventkeyhmac.staging') | Should -BeFalse
        Test-Path (Join-Path $dir 'privacy.eventkeyhmac.secret') | Should -BeFalse
    }
}

Describe 'Get-SecretImportScript' {
    It 'erzeugt ein eigenständiges, fehlerfrei parsebares Skript ohne Geheimnisse' {
        $text = Get-SecretImportScript -Directory "C:\ProgramData\Smb'FileAuditMonitor\secrets"
        $tokens = $null; $errors = $null
        [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors) | Out-Null
        $errors | Should -HaveCount 0
        $text | Should -Match 'function Import-StagedSecrets'
        $text | Should -Match 'function Protect-DpapiBytes'
        $text | Should -Match ([regex]::Escape("Import-StagedSecrets -Directory 'C:\ProgramData\Smb''FileAuditMonitor\secrets'"))
    }
}
