# Pester-5-Tests: Kerberos-Schlüssel (RFC 3962) und Keytab-Format für die AD-Anmeldung am Linux-SQL-Server (lab/sql-kerberos.ps1)

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'lab' 'sql-kerberos.ps1')

    function ConvertTo-Hex([byte[]]$Bytes) { return (($Bytes | ForEach-Object { $_.ToString('x2') }) -join '') }
    function New-TestSecureString([string]$Text) {
        $s = New-Object System.Security.SecureString
        foreach ($c in $Text.ToCharArray()) { $s.AppendChar($c) }
        $s.MakeReadOnly()
        return $s
    }
}

Describe 'Get-KerberosAesKey (RFC 3962, Anhang B)' {
    It 'liefert den AES128-Schlüssel des Testvektors (1 Iteration)' {
        $key = Get-KerberosAesKey -Password (New-TestSecureString 'password') -Salt 'ATHENA.MIT.EDUraeburn' -KeyLength 16 -Iterations 1
        ConvertTo-Hex $key | Should -Be '42263c6e89f4fc28b8df68ee09799f15'
    }

    It 'liefert den AES256-Schlüssel des Testvektors (1200 Iterationen)' {
        $key = Get-KerberosAesKey -Password (New-TestSecureString 'password') -Salt 'ATHENA.MIT.EDUraeburn' -KeyLength 32 -Iterations 1200
        ConvertTo-Hex $key | Should -Be '55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a'
    }

    It 'lehnt andere Schlüssellängen ab' {
        { Get-KerberosAesKey -Password (New-TestSecureString 'x') -Salt 's' -KeyLength 24 } | Should -Throw
    }
}

Describe 'Get-AdUserKerberosSalt' {
    It 'bildet das Salz aus Realm in Großbuchstaben und sAMAccountName' {
        Get-AdUserKerberosSalt -Realm 'beispiel.test' -SamAccountName 'svc-Sql' | Should -BeExactly 'BEISPIEL.TESTsvc-Sql'
    }
}

Describe 'ConvertTo-KeytabBytes' {
    It 'schreibt Version 0x0502 und je Eintrag Prinzipal, Typ, Zeitstempel, Schlüssel und 32-Bit-kvno' {
        $entry = [pscustomobject]@{
            Realm = 'BEISPIEL.TEST'; Components = @('MSSQLSvc', 'sql.beispiel.test:1433'); NameType = 1
            Timestamp = 1; Kvno = 3; EncType = 18; Key = [byte[]](1..32)
        }
        $bytes = ConvertTo-KeytabBytes -Entries @($entry)
        ConvertTo-Hex $bytes[0..1] | Should -Be '0502'
        # Länge des Eintrags (Big Endian) = Rest der Datei
        $len = ([int]$bytes[2] -shl 24) -bor ([int]$bytes[3] -shl 16) -bor ([int]$bytes[4] -shl 8) -bor [int]$bytes[5]
        $len | Should -Be ($bytes.Length - 6)
        # Anzahl Komponenten 2, Realm-Länge 13
        ConvertTo-Hex $bytes[6..9] | Should -Be '0002000d'
        [System.Text.Encoding]::ASCII.GetString($bytes[10..22]) | Should -BeExactly 'BEISPIEL.TEST'
        # Ende: Typ 18, Länge 32, Schlüssel, kvno 3 (32 Bit)
        ConvertTo-Hex $bytes[($bytes.Length - 40)..($bytes.Length - 37)] | Should -Be '00120020'
        ConvertTo-Hex $bytes[($bytes.Length - 4)..($bytes.Length - 1)] | Should -Be '00000003'
    }

    It 'schreibt mehrere Einträge hintereinander' {
        $e = [pscustomobject]@{ Realm = 'R'; Components = @('a'); NameType = 1; Timestamp = 0; Kvno = 2; EncType = 17; Key = [byte[]](1..16) }
        $one = ConvertTo-KeytabBytes -Entries @($e)
        $two = ConvertTo-KeytabBytes -Entries @($e, $e)
        $two.Length | Should -Be (2 * $one.Length - 2)
    }
}

Describe 'New-SqlKeytabEntries' {
    It 'erzeugt je Prinzipal einen AES256- und einen AES128-Eintrag mit derselben kvno' {
        $entries = New-SqlKeytabEntries -Realm 'beispiel.test' -SamAccountName 'svc-sql' -Password (New-TestSecureString 'geheim') `
            -Kvno 5 -Principals @('MSSQLSvc/sql.beispiel.test:1433', 'MSSQLSvc/sql.beispiel.test', 'svc-sql') -Iterations 1
        $entries.Count | Should -Be 6
        ($entries | Select-Object -ExpandProperty EncType | Sort-Object -Unique) | Should -Be @(17, 18)
        @($entries | Where-Object { $_.Kvno -ne 5 }).Count | Should -Be 0
        @($entries | Where-Object { $_.Realm -cne "BEISPIEL.TEST" }).Count | Should -Be 0
        $entries[0].Components | Should -Be @('MSSQLSvc', 'sql.beispiel.test:1433')
        $entries[4].Components | Should -Be @('svc-sql')
        # Alle Prinzipale eines Kontos teilen das Salz und damit den Schlüssel
        (ConvertTo-Hex $entries[0].Key) | Should -Be (ConvertTo-Hex $entries[4].Key)
    }
}

Describe 'New-RandomPassword' {
    It 'liefert ein zufälliges Kennwort mit Groß-, Kleinbuchstaben, Ziffern und Sonderzeichen' {
        $a = [System.Net.NetworkCredential]::new('', (New-RandomPassword -Length 40)).Password
        $b = [System.Net.NetworkCredential]::new('', (New-RandomPassword -Length 40)).Password
        $a.Length | Should -Be 40
        $a | Should -Not -Be $b
        $a | Should -MatchExactly '[A-Z]'
        $a | Should -MatchExactly '[a-z]'
        $a | Should -Match '[0-9]'
        $a | Should -Match '[^A-Za-z0-9]'
    }
}
