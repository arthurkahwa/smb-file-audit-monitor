<#
.SYNOPSIS
    Nur Testumgebung: bereitet die AD-Anmeldung (Kerberos) für einen SQL Server unter Linux (Docker) vor.

.DESCRIPTION
    In Produktion läuft SQL Server unter Windows und ist Mitglied der Domäne; dort ist nichts davon nötig. Damit die
    Testumgebung trotzdem dieselbe Anmeldung wie Produktion verwendet (gMSA der Dienste, Integrated Security, kein
    SQL-Passwort), bekommt der Linux-SQL-Server ein eigenes AD-Dienstkonto und eine Keytab-Datei.

    Das Skript läuft auf einem Domänencontroller (oder mit RSAT-AD-PowerShell) als Domänen-Administrator:
      1. Legt das AD-Benutzerkonto -SamAccountName an (falls nötig), setzt ein zufälliges Kennwort, das nur im
         Speicher dieses Prozesses existiert (nie angezeigt, nie gespeichert), Kennwort läuft nicht ab, nur AES.
      2. Registriert die SPNs MSSQLSvc/<Host>:<Port> und MSSQLSvc/<Host> (setspn -S, prüft Duplikate).
      3. Berechnet die AES-Schlüssel nach RFC 3962 und schreibt eine Keytab mit den SPNs und dem Kontonamen
         (für die LDAP-Abfragen des SQL Servers, network.privilegedadaccount) nach -KeytabPath.
    Die Keytab ist ein Geheimnis: Sie wird mit ACL nur für Administratoren angelegt und muss nach dem Kopieren in
    den Container (lab/sql-kerberos-container.sh) gelöscht werden. Ein erneuter Lauf erzeugt ein neues Kennwort
    und eine neue Keytab (kvno steigt); danach muss die Keytab im Container ersetzt werden.

    Kein Wert der Umgebung ist fest eingetragen; alles kommt aus den Parametern.

.PARAMETER SamAccountName
    sAMAccountName des SQL-Dienstkontos (höchstens 20 Zeichen).

.PARAMETER SqlHostName
    Voll qualifizierter Hostname, unter dem die Clients den SQL Server ansprechen (wie in Server= der
    Verbindungszeichenfolge).

.PARAMETER Port
    TCP-Port des SQL Servers (Standard 1433).

.PARAMETER KeytabPath
    Zieldatei der Keytab.

.EXAMPLE
    .\sql-kerberos.ps1 -SamAccountName svc-sql-docker -SqlHostName sql.domaene.example -KeytabPath C:\Temp\mssql.keytab
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$SamAccountName,
    [string]$SqlHostName,
    [int]$Port = 1433,
    [string]$KeytabPath
)

Set-StrictMode -Version Latest

# n-fold("kerberos", 128) aus RFC 3961, Anhang A.1
$script:KerberosConstant = [byte[]](0x6b, 0x65, 0x72, 0x62, 0x65, 0x72, 0x6f, 0x73, 0x7b, 0x9b, 0x5b, 0x2b, 0x93, 0x13, 0x2b, 0x93)

function Get-SecureStringBytes {
    param([Parameter(Mandatory = $true)][System.Security.SecureString]$Value)
    $plain = [System.Net.NetworkCredential]::new('', $Value).Password
    try { return [System.Text.Encoding]::UTF8.GetBytes($plain) } finally { $plain = $null }
}

function Invoke-AesBlock {
    param([byte[]]$Key, [byte[]]$Block)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $aes.Key = $Key
        $enc = $aes.CreateEncryptor()
        try { return , $enc.TransformFinalBlock($Block, 0, $Block.Length) } finally { $enc.Dispose() }
    }
    finally { $aes.Dispose() }
}

function Get-KerberosAesKey {
    <# AES-Schlüssel nach RFC 3962: DK(PBKDF2-HMAC-SHA1(Kennwort, Salz, Iterationen), "kerberos"). #>
    param(
        [Parameter(Mandatory = $true)][System.Security.SecureString]$Password,
        [Parameter(Mandatory = $true)][string]$Salt,
        [Parameter(Mandatory = $true)][int]$KeyLength,
        [int]$Iterations = 4096
    )
    if ($KeyLength -ne 16 -and $KeyLength -ne 32) { throw "Schlüssellänge $KeyLength wird nicht unterstützt (16 oder 32)." }
    $pw = Get-SecureStringBytes -Value $Password
    try {
        $kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new([byte[]]$pw, [byte[]][System.Text.Encoding]::UTF8.GetBytes($Salt), [int]$Iterations)
        try { $tkey = $kdf.GetBytes($KeyLength) } finally { $kdf.Dispose() }
    }
    finally { [Array]::Clear($pw, 0, $pw.Length) }
    try {
        # DR(tkey, n-fold("kerberos")): K1 = E(tkey, Konstante), K2 = E(tkey, K1), ...
        $out = New-Object System.Collections.Generic.List[byte]
        $block = $script:KerberosConstant
        while ($out.Count -lt $KeyLength) {
            $block = Invoke-AesBlock -Key $tkey -Block $block
            $out.AddRange($block)
        }
        return , ([byte[]]$out.GetRange(0, $KeyLength).ToArray())
    }
    finally { [Array]::Clear($tkey, 0, $tkey.Length) }
}

function Get-AdUserKerberosSalt {
    <# Salz der AES-Schlüssel eines AD-Benutzerkontos: Realm in Großbuchstaben + sAMAccountName (MS-KILE 3.1.1.2). #>
    param([Parameter(Mandatory = $true)][string]$Realm, [Parameter(Mandatory = $true)][string]$SamAccountName)
    return $Realm.ToUpperInvariant() + $SamAccountName
}

function Add-BigEndian {
    param([System.Collections.Generic.List[byte]]$Buffer, [long]$Value, [int]$Size)
    for ($i = $Size - 1; $i -ge 0; $i--) { $Buffer.Add([byte](($Value -shr (8 * $i)) -band 0xff)) }
}

function Add-CountedString {
    param([System.Collections.Generic.List[byte]]$Buffer, [byte[]]$Bytes)
    Add-BigEndian -Buffer $Buffer -Value $Bytes.Length -Size 2
    $Buffer.AddRange($Bytes)
}

function ConvertTo-KeytabBytes {
    <# MIT-Keytab Version 0x0502: je Eintrag Länge, Prinzipal, Namenstyp, Zeitstempel, kvno (8 Bit), Schlüssel, kvno (32 Bit). #>
    param([Parameter(Mandatory = $true)][object[]]$Entries)
    $file = New-Object System.Collections.Generic.List[byte]
    $file.Add(0x05); $file.Add(0x02)
    foreach ($e in $Entries) {
        $b = New-Object System.Collections.Generic.List[byte]
        Add-BigEndian -Buffer $b -Value @($e.Components).Count -Size 2
        Add-CountedString -Buffer $b -Bytes ([System.Text.Encoding]::ASCII.GetBytes($e.Realm))
        foreach ($c in $e.Components) { Add-CountedString -Buffer $b -Bytes ([System.Text.Encoding]::ASCII.GetBytes($c)) }
        Add-BigEndian -Buffer $b -Value $e.NameType -Size 4
        Add-BigEndian -Buffer $b -Value $e.Timestamp -Size 4
        $b.Add([byte]($e.Kvno -band 0xff))
        Add-BigEndian -Buffer $b -Value $e.EncType -Size 2
        Add-CountedString -Buffer $b -Bytes $e.Key
        Add-BigEndian -Buffer $b -Value $e.Kvno -Size 4
        Add-BigEndian -Buffer $file -Value $b.Count -Size 4
        $file.AddRange($b)
    }
    return , $file.ToArray()
}

function New-SqlKeytabEntries {
    <# Keytab-Einträge (AES256 und AES128) für alle Prinzipale eines AD-Benutzerkontos. #>
    param(
        [Parameter(Mandatory = $true)][string]$Realm,
        [Parameter(Mandatory = $true)][string]$SamAccountName,
        [Parameter(Mandatory = $true)][System.Security.SecureString]$Password,
        [Parameter(Mandatory = $true)][int]$Kvno,
        [Parameter(Mandatory = $true)][string[]]$Principals,
        [int]$Iterations = 4096
    )
    $realmUpper = $Realm.ToUpperInvariant()
    $salt = Get-AdUserKerberosSalt -Realm $Realm -SamAccountName $SamAccountName
    $keys = @(
        @{ EncType = 18; Key = (Get-KerberosAesKey -Password $Password -Salt $salt -KeyLength 32 -Iterations $Iterations) },
        @{ EncType = 17; Key = (Get-KerberosAesKey -Password $Password -Salt $salt -KeyLength 16 -Iterations $Iterations) }
    )
    $now = [long][Math]::Floor(([DateTimeOffset]::UtcNow).ToUnixTimeSeconds())
    $entries = New-Object System.Collections.Generic.List[object]
    foreach ($p in $Principals) {
        foreach ($k in $keys) {
            $entries.Add([pscustomobject]@{
                    Realm = $realmUpper; Components = @($p.Split('/')); NameType = 1
                    Timestamp = $now; Kvno = $Kvno; EncType = $k.EncType; Key = $k.Key
                })
        }
    }
    return , $entries.ToArray()
}

function New-RandomPassword {
    <# Zufälliges Kennwort als SecureString; enthält jede Zeichenklasse. #>
    param([int]$Length = 64)
    $classes = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+-.:=?@_~')
    $all = -join $classes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $next = {
            param([int]$Max)
            $buf = New-Object byte[] 4
            do { $rng.GetBytes($buf); $v = [BitConverter]::ToUInt32($buf, 0) } while ($v -ge ([uint32]::MaxValue - ([uint32]::MaxValue % $Max)))
            return [int]($v % $Max)
        }
        $chars = New-Object System.Collections.Generic.List[char]
        foreach ($c in $classes) { $chars.Add($c[(& $next $c.Length)]) }
        while ($chars.Count -lt $Length) { $chars.Add($all[(& $next $all.Length)]) }
        # Mischen (Fisher-Yates)
        for ($i = $chars.Count - 1; $i -gt 0; $i--) { $j = & $next ($i + 1); $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t }
        $secure = New-Object System.Security.SecureString
        foreach ($c in $chars) { $secure.AppendChar($c) }
        $chars.Clear()
        $secure.MakeReadOnly()
        return $secure
    }
    finally { $rng.Dispose() }
}

function Write-ProtectedFile {
    <# Schreibt Bytes in eine neue Datei, deren ACL nur SYSTEM und Administratoren zulässt. #>
    param([string]$Path, [byte[]]$Bytes)
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $sec = New-Object System.Security.AccessControl.FileSecurity
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier $sid), 'FullControl', 'Allow')))
    }
    $fs = [System.IO.File]::Create($Path, 4096, [System.IO.FileOptions]::None, $sec)
    try { $fs.Write($Bytes, 0, $Bytes.Length) } finally { $fs.Dispose() }
}

# Beim Dot-Sourcing (Pester) nur die Funktionen laden
if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $ErrorActionPreference = 'Stop'
    foreach ($p in 'SamAccountName', 'SqlHostName', 'KeytabPath') {
        if ([string]::IsNullOrWhiteSpace((Get-Variable -Name $p -ValueOnly))) { throw "Parameter -$p fehlt." }
    }
    Import-Module ActiveDirectory
    $domain = Get-ADDomain
    $realm = $domain.DNSRoot.ToUpperInvariant()
    $spns = @("MSSQLSvc/${SqlHostName}:$Port", "MSSQLSvc/$SqlHostName")

    $user = Get-ADUser -Filter "SamAccountName -eq '$SamAccountName'" -ErrorAction SilentlyContinue
    if (-not $user) {
        if ($PSCmdlet.ShouldProcess($SamAccountName, 'AD-Dienstkonto anlegen')) {
            New-ADUser -Name $SamAccountName -SamAccountName $SamAccountName -Enabled $false `
                -Description 'SQL Server (Linux) der Testumgebung: Dienstkonto für Kerberos' | Out-Null
            Write-Host "[sql-kerberos] Konto $SamAccountName angelegt."
        }
    }
    if (-not $PSCmdlet.ShouldProcess($SamAccountName, 'Kennwort neu setzen, SPNs registrieren, Keytab schreiben')) { return }

    $password = New-RandomPassword
    Set-ADAccountPassword -Identity $SamAccountName -Reset -NewPassword $password
    Set-ADUser -Identity $SamAccountName -PasswordNeverExpires $true -CannotChangePassword $true `
        -KerberosEncryptionType AES128, AES256 -Enabled $true
    foreach ($spn in $spns) {
        $out = & setspn.exe -S $spn "$($domain.NetBIOSName)\$SamAccountName" 2>&1
        if ($LASTEXITCODE -ne 0 -and ($out -join ' ') -notmatch 'Duplicate SPN found' ) { throw "setspn $spn fehlgeschlagen: $($out -join ' ')" }
        if (($out -join ' ') -match 'Duplicate SPN found') {
            $owner = Get-ADObject -LDAPFilter "(servicePrincipalName=$spn)" -Properties sAMAccountName
            if (@($owner).Count -ne 1 -or $owner.sAMAccountName -ne $SamAccountName) { throw "SPN $spn gehört einem anderen Konto." }
        }
    }
    $kvno = [int](Get-ADUser -Identity $SamAccountName -Properties 'msDS-KeyVersionNumber').'msDS-KeyVersionNumber'
    $entries = New-SqlKeytabEntries -Realm $realm -SamAccountName $SamAccountName -Password $password -Kvno $kvno -Principals ($spns + $SamAccountName)
    $password.Dispose()
    Write-ProtectedFile -Path $KeytabPath -Bytes (ConvertTo-KeytabBytes -Entries $entries)
    foreach ($e in $entries) { [Array]::Clear($e.Key, 0, $e.Key.Length) }
    Write-Host "[sql-kerberos] Keytab geschrieben: $KeytabPath (Realm $realm, kvno $kvno, Prinzipale: $(($spns + $SamAccountName) -join ', '))."
    Write-Host '[sql-kerberos] Keytab in den Container kopieren und danach hier löschen.'
}
catch {
    Write-Host "[sql-kerberos] FEHLER: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
