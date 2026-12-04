# Pester-5-Tests: AD-Schritte des Gesamtinstallers (lib/ad.ps1): gMSA, SPN, Benutzerrechte in der DC-Richtlinie.

BeforeAll {
    # Attrappen für die AD-Cmdlets (auf macOS/Linux nicht vorhanden), damit Pester sie mocken kann
    function Get-KdsRootKey { }
    function Get-ADServiceAccount { param($Identity, $Filter, $Properties) }
    function New-ADServiceAccount { param($Name, $DNSHostName, $PrincipalsAllowedToRetrieveManagedPassword, $KerberosEncryptionType, $ManagedPasswordIntervalInDays, $Description) }
    function Set-ADServiceAccount { param($Identity, $PrincipalsAllowedToRetrieveManagedPassword, $KerberosEncryptionType) }
    function Get-ADComputer { param($Identity) }
    function Test-ADServiceAccount { param($Identity) }
    function Install-ADServiceAccount { param($Identity) }
    . (Join-Path $PSScriptRoot '..' 'lib' 'ad.ps1')
}

Describe 'Get-GmsaLogonName' {
    It 'bildet DOMÄNE\name$ aus NetBIOS-Name und gMSA-Namen' {
        Get-GmsaLogonName -NetBiosDomain 'BEISPIEL' -Name 'sfam-web' | Should -BeExactly 'BEISPIEL\sfam-web$'
    }

    It 'lehnt Namen über 15 Zeichen oder mit $ ab' {
        { Get-GmsaLogonName -NetBiosDomain 'B' -Name 'ein-viel-zu-langer-name' } | Should -Throw
        { Get-GmsaLogonName -NetBiosDomain 'B' -Name 'sfam-web$' } | Should -Throw
    }
}

Describe 'Assert-KdsRootKey' {
    It 'bricht ohne KDS-Stammschlüssel mit Hinweis ab' {
        Mock Get-KdsRootKey { }
        { Assert-KdsRootKey } | Should -Throw '*Add-KdsRootKey*'
    }

    It 'bricht ab, solange der Schlüssel noch nicht wirksam ist' {
        Mock Get-KdsRootKey { [pscustomobject]@{ KeyId = [guid]::NewGuid(); EffectiveTime = (Get-Date).AddHours(2) } }
        { Assert-KdsRootKey } | Should -Throw '*wirksam*'
    }

    It 'akzeptiert einen wirksamen Schlüssel' {
        Mock Get-KdsRootKey { [pscustomobject]@{ KeyId = [guid]::NewGuid(); EffectiveTime = (Get-Date).AddHours(-11) } }
        { Assert-KdsRootKey } | Should -Not -Throw
    }
}

Describe 'Set-GmsaAccount' {
    BeforeEach {
        Mock Get-ADComputer { [pscustomobject]@{ DistinguishedName = 'CN=FS1,OU=Server,DC=beispiel,DC=test'; SID = 'S-1-5-21-1-1-1-1001' } }
    }

    It 'legt ein fehlendes gMSA nur mit AES und dem Rechner als Abrufberechtigtem an' {
        Mock Get-ADServiceAccount { }
        Mock New-ADServiceAccount { }
        Set-GmsaAccount -Name 'sfam-web' -DnsDomain 'beispiel.test' -ComputerName 'FS1' | Should -BeTrue
        Should -Invoke New-ADServiceAccount -Times 1 -Exactly -ParameterFilter {
            $Name -eq 'sfam-web' -and $DNSHostName -eq 'sfam-web.beispiel.test' -and
            @($PrincipalsAllowedToRetrieveManagedPassword) -contains 'CN=FS1,OU=Server,DC=beispiel,DC=test' -and
            (@($KerberosEncryptionType) -join ',') -eq 'AES128,AES256'
        }
    }

    It 'verweigert ein gMSA, das andere Hosts abrufen dürfen (je Host ein eigenes gMSA)' {
        Mock Get-ADServiceAccount { [pscustomobject]@{ PrincipalsAllowedToRetrieveManagedPassword = @('CN=WEB1,DC=beispiel,DC=test') } }
        Mock Set-ADServiceAccount { }
        { Set-GmsaAccount -Name 'sfam-web' -DnsDomain 'beispiel.test' -ComputerName 'FS1' } | Should -Throw '*WEB1*'
        Should -Invoke Set-ADServiceAccount -Times 0 -Exactly
    }

    It 'verweigert auch, wenn neben diesem Host weitere Hosts berechtigt sind' {
        Mock Get-ADServiceAccount { [pscustomobject]@{ PrincipalsAllowedToRetrieveManagedPassword = @('CN=FS1,OU=Server,DC=beispiel,DC=test', 'CN=WEB1,DC=beispiel,DC=test') } }
        { Set-GmsaAccount -Name 'sfam-web' -DnsDomain 'beispiel.test' -ComputerName 'FS1' } | Should -Throw '*WEB1*'
    }

    It 'trägt diesen Host ein, wenn das gMSA noch niemandem zugeordnet ist' {
        Mock Get-ADServiceAccount { [pscustomobject]@{ PrincipalsAllowedToRetrieveManagedPassword = @() } }
        Mock Set-ADServiceAccount { }
        Set-GmsaAccount -Name 'sfam-web' -DnsDomain 'beispiel.test' -ComputerName 'FS1' | Should -BeTrue
        Should -Invoke Set-ADServiceAccount -Times 1 -Exactly -ParameterFilter { @($PrincipalsAllowedToRetrieveManagedPassword).Count -eq 1 }
    }

    It 'ändert nichts, wenn der Rechner schon berechtigt ist' {
        Mock Get-ADServiceAccount { [pscustomobject]@{ PrincipalsAllowedToRetrieveManagedPassword = @('CN=FS1,OU=Server,DC=beispiel,DC=test') } }
        Mock Set-ADServiceAccount { }
        Mock New-ADServiceAccount { }
        Set-GmsaAccount -Name 'sfam-web' -DnsDomain 'beispiel.test' -ComputerName 'FS1' | Should -BeFalse
        Should -Invoke Set-ADServiceAccount -Times 0 -Exactly
        Should -Invoke New-ADServiceAccount -Times 0 -Exactly
    }
}

Describe 'Install-GmsaOnHost' {
    It 'installiert nur, wenn der Test fehlschlägt, und prüft danach erneut' {
        $script:calls = 0
        Mock Test-ADServiceAccount { $script:calls++; $script:calls -gt 1 }
        Mock Install-ADServiceAccount { }
        Install-GmsaOnHost -Name 'sfam-web' | Should -BeTrue
        Should -Invoke Install-ADServiceAccount -Times 1 -Exactly
    }

    It 'bricht ab, wenn das gMSA nach der Installation nicht nutzbar ist' {
        Mock Test-ADServiceAccount { $false }
        Mock Install-ADServiceAccount { }
        { Install-GmsaOnHost -Name 'sfam-web' } | Should -Throw '*sfam-web*'
    }

    It 'ändert nichts, wenn das gMSA bereits nutzbar ist' {
        Mock Test-ADServiceAccount { $true }
        Mock Install-ADServiceAccount { }
        Install-GmsaOnHost -Name 'sfam-web' | Should -BeFalse
        Should -Invoke Install-ADServiceAccount -Times 0 -Exactly
    }
}

Describe 'Set-InfPrivilegeSid' {
    BeforeAll {
        $script:Inf = @(
            '[Unicode]', 'Unicode=yes',
            '[Privilege Rights]',
            'SeServiceLogonRight = *S-1-5-20,*S-1-5-21-1-1-1-500',
            'SeSecurityPrivilege = *S-1-5-32-544',
            '[Version]', 'signature="$CHICAGO$"'
        )
    }

    It 'ergänzt eine SID in einer vorhandenen Zeile' {
        $r = Set-InfPrivilegeSid -Lines $script:Inf -Right 'SeSecurityPrivilege' -Sid 'S-1-5-21-1-1-1-2001' -Present $true
        $r.Changed | Should -BeTrue
        $r.Lines | Should -Contain 'SeSecurityPrivilege = *S-1-5-32-544,*S-1-5-21-1-1-1-2001'
    }

    It 'lässt ein in der Richtlinie nicht festgelegtes Recht unverändert (sonst würde die GPO es auf das gMSA beschränken)' {
        $r = Set-InfPrivilegeSid -Lines $script:Inf -Right 'SeBatchLogonRight' -Sid 'S-1-5-21-1-1-1-2001' -Present $true
        $r.Changed | Should -BeFalse
        $r.Defined | Should -BeFalse
        $r.Lines | Should -Be $script:Inf
    }

    It 'ist idempotent' {
        $r = Set-InfPrivilegeSid -Lines $script:Inf -Right 'SeServiceLogonRight' -Sid 'S-1-5-20' -Present $true
        $r.Changed | Should -BeFalse
        $r.Lines | Should -Be $script:Inf
    }

    It 'entfernt eine SID und lässt die übrigen stehen' {
        $r = Set-InfPrivilegeSid -Lines $script:Inf -Right 'SeServiceLogonRight' -Sid 'S-1-5-20' -Present $false
        $r.Changed | Should -BeTrue
        $r.Lines | Should -Contain 'SeServiceLogonRight = *S-1-5-21-1-1-1-500'
    }
}

Describe 'Grant-LocalUserRight' {
    It 'vergibt das Recht lokal und behält die übrigen Einträge' {
        Mock Export-LocalUserRights { @('[Privilege Rights]', 'SeBatchLogonRight = *S-1-5-32-544,IIS_IUSRS') }
        Mock Resolve-NameToSid { if ($Name -eq 'IIS_IUSRS') { 'S-1-5-32-568' } }
        Mock Import-LocalUserRights { }
        Grant-LocalUserRight -Right 'SeBatchLogonRight' -Sid 'S-1-5-21-1-1-1-2006' | Should -BeTrue
        Should -Invoke Import-LocalUserRights -Times 1 -Exactly -ParameterFilter {
            $InfContent -match 'SeBatchLogonRight = \*S-1-5-32-544,\*S-1-5-32-568,\*S-1-5-21-1-1-1-2006'
        }
    }

    It 'ändert nichts, wenn das Konto (auch mit Namen exportiert) das Recht schon hat' {
        Mock Export-LocalUserRights { @('[Privilege Rights]', 'SeBatchLogonRight = sfam-web$') }
        Mock Resolve-NameToSid { 'S-1-5-21-1-1-1-2006' }
        Mock Import-LocalUserRights { }
        Grant-LocalUserRight -Right 'SeBatchLogonRight' -Sid 'S-1-5-21-1-1-1-2006' | Should -BeFalse
        Should -Invoke Import-LocalUserRights -Times 0 -Exactly
    }
}

Describe 'Step-GptIniVersion' {
    It 'erhöht die Computer-Version (untere 16 Bit) und behält die Benutzer-Version' {
        $r = Step-GptIniVersion -Text "[General]`r`nVersion=65539`r`n"
        $r.Version | Should -Be 65540
        $r.Text | Should -Match 'Version=65540'
    }

    It 'bricht ohne Versionszeile ab' {
        { Step-GptIniVersion -Text "[General]`r`n" } | Should -Throw
    }
}
