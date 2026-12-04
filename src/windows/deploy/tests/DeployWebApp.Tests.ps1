# Pester-5-Tests: Web-App-Schritte des Gesamtinstallers (lib/webapp.ps1): Zertifikatsauswahl, web.config, Geheimnisse.

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'lib' 'webapp.ps1')

    $script:Now = [datetime]'2026-12-01T12:00:00'
    function New-Cert([string]$Thumb, [string[]]$Dns, [datetime]$NotAfter, [bool]$Key = $true, [string[]]$Eku = @('1.3.6.1.5.5.7.3.1'), [datetime]$NotBefore = '2026-01-01') {
        [pscustomobject]@{
            Thumbprint = $Thumb; DnsNameList = @($Dns | ForEach-Object { [pscustomobject]@{ Unicode = $_ } }); NotAfter = $NotAfter
            NotBefore = $NotBefore; HasPrivateKey = $Key; EnhancedKeyUsageList = @($Eku | ForEach-Object { [pscustomobject]@{ ObjectId = $_ } })
        }
    }
}

Describe 'Select-HttpsCertificate' {
    It 'wählt das am längsten gültige passende Zertifikat' {
        $c = @(
            (New-Cert 'A' @('audit.beispiel.test') '2027-01-01'),
            (New-Cert 'B' @('audit.beispiel.test') '2028-01-01'),
            (New-Cert 'C' @('anderer.beispiel.test') '2029-01-01')
        )
        (Select-HttpsCertificate -Certificates $c -HostName 'audit.beispiel.test' -Now $script:Now).Thumbprint | Should -Be 'B'
    }

    It 'verwirft abgelaufene, bald ablaufende, schlüssellose und Zertifikate ohne Serverauthentifizierung' {
        $c = @(
            (New-Cert 'ALT' @('audit.beispiel.test') '2026-11-01'),
            (New-Cert 'BALD' @('audit.beispiel.test') '2026-12-10'),
            (New-Cert 'OHNE' @('audit.beispiel.test') '2028-01-01' -Key $false),
            (New-Cert 'EKU' @('audit.beispiel.test') '2028-01-01' -Eku @('1.3.6.1.5.5.7.3.2'))
        )
        Select-HttpsCertificate -Certificates $c -HostName 'audit.beispiel.test' -Now $script:Now | Should -BeNullOrEmpty
    }

    It 'vergleicht den Hostnamen ohne Groß-/Kleinschreibung' {
        $c = @(New-Cert 'A' @('AUDIT.Beispiel.test') '2028-01-01')
        (Select-HttpsCertificate -Certificates $c -HostName 'audit.beispiel.test' -Now $script:Now).Thumbprint | Should -Be 'A'
    }
}

Describe 'Set-WebConfigEnvironment' {
    BeforeAll {
        $script:Xml = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <location path="." inheritInChildApplications="false">
    <system.webServer>
      <handlers><add name="aspNetCore" path="*" verb="*" modules="AspNetCoreModuleV2" resourceType="Unspecified" /></handlers>
      <aspNetCore processPath=".\SmbFileAuditMonitor.WebApp.exe" stdoutLogEnabled="false" stdoutLogFile=".\logs\stdout" hostingModel="inprocess">
        <environmentVariables><environmentVariable name="ALT" value="1" /></environmentVariables>
      </aspNetCore>
    </system.webServer>
  </location>
</configuration>
'@
    }

    It 'ersetzt die Umgebungsvariablen vollständig und in fester Reihenfolge' {
        $doc = Set-WebConfigEnvironment -Xml $script:Xml -Variables ([ordered]@{ B = '2'; A = 'x&y' })
        $vars = @($doc.SelectNodes('//aspNetCore/environmentVariables/environmentVariable'))
        $vars.Count | Should -Be 2
        $vars[0].name | Should -Be 'A'
        $vars[0].value | Should -Be 'x&y'
        $vars[1].name | Should -Be 'B'
    }

    It 'legt den Abschnitt an, wenn er fehlt, und erzwingt in-process' {
        $plain = $script:Xml -replace '(?s)<environmentVariables>.*</environmentVariables>', '' -replace 'hostingModel="inprocess"', 'hostingModel="outofprocess"'
        $doc = Set-WebConfigEnvironment -Xml $plain -Variables ([ordered]@{ A = '1' })
        @($doc.SelectNodes('//aspNetCore/environmentVariables/environmentVariable')).Count | Should -Be 1
        $doc.SelectSingleNode('//aspNetCore').hostingModel | Should -Be 'inprocess'
    }

    It 'bricht ohne aspNetCore-Element ab' {
        { Set-WebConfigEnvironment -Xml '<configuration/>' -Variables @{ A = '1' } } | Should -Throw
    }
}

Describe 'Write-WebConfig' {
    It 'schreibt UTF-8 mit passender XML-Deklaration und ist beim zweiten Lauf unverändert' {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) ('sfam-wc-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path (Join-Path $dir 'ziel') -Force | Out-Null
        $tpl = Join-Path $dir 'web.config'
        Set-Content -LiteralPath $tpl -Value '<?xml version="1.0" encoding="utf-8"?><configuration><system.webServer><aspNetCore processPath=".\x.exe" hostingModel="inprocess" /></system.webServer></configuration>' -Encoding UTF8
        Write-WebConfig -TemplatePath $tpl -Target (Join-Path $dir 'ziel') -Variables ([ordered]@{ A = 'ä' }) | Should -BeTrue
        $bytes = [System.IO.File]::ReadAllBytes((Join-Path $dir 'ziel' 'web.config'))
        $text = [System.Text.Encoding]::UTF8.GetString($bytes)
        $text | Should -Match 'encoding="utf-8"'
        $bytes[0] | Should -Not -Be 0xEF
        ([xml]$text).configuration | Should -Not -BeNullOrEmpty
        Write-WebConfig -TemplatePath $tpl -Target (Join-Path $dir 'ziel') -Variables ([ordered]@{ A = 'ä' }) | Should -BeFalse
        Remove-Item -LiteralPath $dir -Recurse -Force
    }
}

Describe 'Get-WebAppEnvironmentVariables' {
    It 'enthält die umgebungsspezifischen Schlüssel und kein Passwort' {
        $v = Get-WebAppEnvironmentVariables -Environment 'Production' -ConnectionString 'Server=s;Database=d;Integrated Security=True' `
            -DnsDomain 'beispiel.test' -DomainDn 'DC=beispiel,DC=test' -DigestStorageTarget '\\FS1\digests' -SecretsDirectory 'C:\ProgramData\x\secrets' -LogDirectory '' -PublicUrl 'https://audit.beispiel.test/'
        $v['ASPNETCORE_ENVIRONMENT'] | Should -Be 'Production'
        $v['WatcherSettings__WebAppNotifyUrl'] | Should -Be 'https://audit.beispiel.test/'
        $v['Telemetry__AllowAnonymousMetrics'] | Should -Be 'false'
        $v['Logging__EventLog__LogLevel__Default'] | Should -Be 'Warning'
        $v['ConnectionStrings__FileAudit'] | Should -Be 'Server=s;Database=d;Integrated Security=True'
        $v['Auth__Ldap__Server'] | Should -Be 'beispiel.test'
        $v['Auth__Ldap__BaseDn'] | Should -Be 'DC=beispiel,DC=test'
        $v['Auth__Ldap__UpnSuffix'] | Should -Be 'beispiel.test'
        $v['LedgerSettings__DigestStorageTarget'] | Should -Be '\\FS1\digests'
        $v['Secrets__Directory'] | Should -Be 'C:\ProgramData\x\secrets'
        $v.Contains('Paths__LogDirectory') | Should -BeFalse
        ($v.Values -join ' ') | Should -Not -Match '(?i)password'
    }
}

Describe 'ConvertTo-WebSecretPayload' {
    It 'stellt den Header SFSB, Version 1 und den Bereich voran' {
        $p = ConvertTo-WebSecretPayload -Secret ([byte[]](9, 8))
        ($p | ForEach-Object { $_ }) -join ',' | Should -Be '83,70,83,66,1,1,9,8'
    }
}

Describe 'Get-DigestTargetShare' {
    It 'erkennt eine Freigabe auf diesem Host' {
        $r = Get-DigestTargetShare -Target '\\fs1\digests' -ComputerName 'FS1' -DnsDomain 'beispiel.test'
        $r.Local | Should -BeTrue
        $r.ShareName | Should -Be 'digests'
    }

    It 'erkennt den vollqualifizierten Namen dieses Hosts' {
        (Get-DigestTargetShare -Target '\\fs1.beispiel.test\digests' -ComputerName 'FS1' -DnsDomain 'beispiel.test').Local | Should -BeTrue
    }

    It 'meldet ein Ziel auf einem anderen Host als entfernt' {
        (Get-DigestTargetShare -Target '\\fs2\digests' -ComputerName 'FS1' -DnsDomain 'beispiel.test').Local | Should -BeFalse
    }

    It 'lehnt Unterverzeichnisse und lokale Pfade ab' {
        { Get-DigestTargetShare -Target '\\fs1\digests\sub' -ComputerName 'FS1' -DnsDomain 'b' } | Should -Throw
        { Get-DigestTargetShare -Target 'C:\digests' -ComputerName 'FS1' -DnsDomain 'b' } | Should -Throw
    }
}

Describe 'ConvertTo-ComparableSddl' {
    It 'ignoriert das von Windows ergänzte AI-Kennzeichen' {
        $a = [pscustomobject]@{}; $a | Add-Member ScriptMethod GetSecurityDescriptorSddlForm { param($s) 'O:BAD:PAI(A;OICI;FA;;;SY)' }
        $b = [pscustomobject]@{}; $b | Add-Member ScriptMethod GetSecurityDescriptorSddlForm { param($s) 'O:BAD:P(A;OICI;FA;;;SY)' }
        ConvertTo-ComparableSddl $a | Should -Be (ConvertTo-ComparableSddl $b)
    }
}

Describe 'Get-WebSecretFileName' {
    It 'bildet den Dateinamen wie FileSecretStore (klein, .secret)' {
        Get-WebSecretFileName -Name 'JwtSigningKey' | Should -Be 'jwtsigningkey.secret'
        { Get-WebSecretFileName -Name '../x' } | Should -Throw
    }
}
