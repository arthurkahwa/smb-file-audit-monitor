# Pester-5-Tests: Dateiformat des DPAPI-Secret-Stores (muss FileSecretStore/SecretBlobHeader entsprechen)

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install-service.ps1')

    function New-TestSecureString([string]$Text) {
        $s = New-Object System.Security.SecureString
        foreach ($c in $Text.ToCharArray()) { $s.AppendChar($c) }
        $s.MakeReadOnly()
        return $s
    }
}

Describe 'Get-SecretFileName' {
    It 'bildet den Namen klein geschrieben auf name.secret ab' {
        Get-SecretFileName -Name 'Privacy.SubjectKeyHmac' | Should -Be 'privacy.subjectkeyhmac.secret'
    }

    It 'lehnt unzulässige Namen ab' -TestCases @(
        @{ Name = '.versteckt' }, @{ Name = 'a/b' }, @{ Name = 'ä' }, @{ Name = ('x' * 65) }
    ) {
        { Get-SecretFileName -Name $Name } | Should -Throw
    }
}

Describe 'Get-SecretEntropy' {
    It 'bindet die Entropie an den normalisierten Namen' {
        $expected = [System.Text.Encoding]::UTF8.GetBytes('SmbFileAuditMonitor.Secret:sql.password')
        Get-SecretEntropy -Name 'Sql.Password' | Should -Be $expected
    }
}

Describe 'ConvertTo-SecretPayload' {
    It 'stellt Magic SFSB, Version 1 und Bereich CurrentUser voran' {
        $payload = ConvertTo-SecretPayload -Secret ([byte[]](7, 8, 9))
        $payload.Length | Should -Be 9
        $payload | Should -Be ([byte[]](0x53, 0x46, 0x53, 0x42, 1, 1, 7, 8, 9))
    }

    It 'lehnt leere Geheimnisse ab' {
        { ConvertTo-SecretPayload -Secret ([byte[]]@()) } | Should -Throw
    }
}

Describe 'ConvertFrom-SecureBase64Key' {
    It 'dekodiert einen Base64-Schlüssel aus einer SecureString' {
        $bytes = [byte[]](1..32)
        $secure = New-TestSecureString ([Convert]::ToBase64String($bytes))
        $result = ConvertFrom-SecureBase64Key -Value $secure -Name 'Privacy.EventKeyHmac' -MinimumLength 32
        $result | Should -Be $bytes
    }

    It 'lehnt zu kurze Schlüssel ab, ohne den Wert zu nennen' {
        $text = [Convert]::ToBase64String([byte[]](1..16))
        $secure = New-TestSecureString $text
        $err = { ConvertFrom-SecureBase64Key -Value $secure -Name 'Privacy.EventKeyHmac' -MinimumLength 32 } | Should -Throw -PassThru
        $err.Exception.Message | Should -Match 'Privacy.EventKeyHmac'
        $err.Exception.Message | Should -Not -Match ([regex]::Escape($text))
    }

    It 'lehnt Werte ab, die kein Base64 sind' {
        $secure = New-TestSecureString 'kein base64 !!'
        { ConvertFrom-SecureBase64Key -Value $secure -Name 'Privacy.SubjectKeyHmac' -MinimumLength 32 } | Should -Throw '*Base64*'
    }
}

Describe 'ConvertFrom-SecureUtf8' {
    It 'liefert die UTF-8-Bytes des Passworts' {
        $secure = New-TestSecureString 'Pässwort1'
        $result = ConvertFrom-SecureUtf8 -Value $secure
        $result | Should -Be ([System.Text.Encoding]::UTF8.GetBytes('Pässwort1'))
    }
}
