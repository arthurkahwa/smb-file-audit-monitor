# Pester-5-Tests: Parameteroberfläche, Hilfe und Einstiegspunkt des Skripts

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot '..' 'install-service.ps1'
    $tokens = $null; $errors = $null
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$tokens, [ref]$errors)
    $script:ParseErrors = $errors
    $script:Params = @{}
    foreach ($p in $script:Ast.ParamBlock.Parameters) { $script:Params[$p.Name.VariablePath.UserPath] = $p }

    function Get-ParamPosition($p) {
        foreach ($attr in $p.Attributes) {
            if ($attr -is [System.Management.Automation.Language.AttributeAst] -and $attr.TypeName.Name -eq 'Parameter') {
                foreach ($arg in $attr.NamedArguments) { if ($arg.ArgumentName -eq 'Position') { return [int]$arg.Argument.Value } }
            }
        }
        return $null
    }
    function Test-PipelineByName($p) {
        foreach ($attr in $p.Attributes) {
            if ($attr -is [System.Management.Automation.Language.AttributeAst] -and $attr.TypeName.Name -eq 'Parameter') {
                foreach ($arg in $attr.NamedArguments) { if ($arg.ArgumentName -eq 'ValueFromPipelineByPropertyName') { return $true } }
            }
        }
        return $false
    }
}

Describe 'Parameter von install-service.ps1' {
    It 'parst fehlerfrei' {
        $script:ParseErrors | Should -HaveCount 0
    }

    It 'hält die Positionen 0–3 der Spec-Vorlage und setzt Environment und ServiceAccount dahinter' {
        Get-ParamPosition $script:Params['ServiceName'] | Should -Be 0
        Get-ParamPosition $script:Params['PublishPath'] | Should -Be 1
        Get-ParamPosition $script:Params['InstallPath'] | Should -Be 2
        Get-ParamPosition $script:Params['DisplayName'] | Should -Be 3
        Get-ParamPosition $script:Params['Environment'] | Should -Be 4
        Get-ParamPosition $script:Params['ServiceAccount'] | Should -Be 5
    }

    It 'nimmt Geheimnisse nur als SecureString an, auch über die Pipeline' -TestCases @(
        @{ Name = 'SubjectKeyHmac' }, @{ Name = 'EventKeyHmac' }, @{ Name = 'SqlPassword' }, @{ Name = 'ServiceAccountPassword' }
    ) {
        $script:Params[$Name].StaticType | Should -Be ([System.Security.SecureString])
        Test-PipelineByName $script:Params[$Name] | Should -BeTrue
    }

    It 'hat keinen Klartext-Parameter für Geheimnisse' {
        foreach ($p in $script:Params.Values) {
            if ($p.StaticType -ne [System.Management.Automation.SwitchParameter] -and $p.Name.VariablePath.UserPath -match 'Password|Hmac|Key$|Secret') {
                $p.StaticType | Should -Be ([System.Security.SecureString]) -Because $p.Name.VariablePath.UserPath
            }
        }
    }

    It 'unterstützt -WhatIf, -Uninstall und -PurgeData' {
        $cmd = Get-Command $script:ScriptPath
        $cmd.Parameters.Keys | Should -Contain 'WhatIf'
        $cmd.Parameters.Keys | Should -Contain 'Uninstall'
        $cmd.Parameters.Keys | Should -Contain 'PurgeData'
    }
}

Describe 'Hilfe' {
    It 'beschreibt Zweck, Geheimnis-Mechanismus und Beispiele auf Deutsch' {
        $help = Get-Help $script:ScriptPath -Full | Out-String
        $help | Should -Match 'Watcher-Dienst'
        $help | Should -Match 'geplante Aufgabe'
        $help | Should -Match 'Uninstall'
        (Get-Help $script:ScriptPath).examples.example.Count | Should -BeGreaterOrEqual 3
    }
}

Describe 'Keine umgebungsspezifischen Werte' {
    It 'enthält keine Domänen-, Host- oder Domänen-SID-Werte' {
        $text = Get-Content -LiteralPath $script:ScriptPath -Raw
        $text | Should -Not -Match '\.local\b'
        $text | Should -Not -Match 'ap-architekten'
        $text | Should -Not -Match 'S-1-5-21-'
        $text | Should -Not -Match 'util0\d'
    }
}

Describe 'Einstiegspunkt' {
    It 'meldet Fehler auf Deutsch und endet mit Exitcode 1' {
        $pwsh = (Get-Process -Id $PID).Path
        $out = & $pwsh -NoProfile -NonInteractive -File $script:ScriptPath -PublishPath 'C:\Deploy\fehlt' -Environment 'Development' 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match 'FEHLER'
    }
}

Describe 'Kompatibilität mit Windows PowerShell 5.1' {
    It 'ist als UTF-8 mit BOM gespeichert (5.1 liest Dateien ohne BOM als ANSI)' {
        $bytes = [System.IO.File]::ReadAllBytes($script:ScriptPath)
        $bytes[0..2] | Should -Be @(0xEF, 0xBB, 0xBF)
    }

    It 'begrenzt erweiterbare Zeichenfolgen nur mit ASCII-Anführungszeichen (typografische gelten als Begrenzer)' {
        $tokens = $null; $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$tokens, [ref]$errors) | Out-Null
        foreach ($t in $tokens | Where-Object { $_.Kind -eq 'StringExpandable' }) {
            [int]$t.Text[0] | Should -Be 0x22 -Because $t.Text
            [int]$t.Text[$t.Text.Length - 1] | Should -Be 0x22 -Because $t.Text
        }
    }
}

Describe 'ACLs nur über Handles' {
    It 'verwendet kein Set-Acl (folgt Links) und dokumentiert das verbleibende Zeitfenster' {
        $text = Get-Content -LiteralPath $script:ScriptPath -Raw
        $text | Should -Not -Match '(?m)^\s*Set-Acl\b'
        $help = Get-Help $script:ScriptPath -Full | Out-String
        $help | Should -Match 'Zeitfenster'
    }

    It 'beschreibt die Handle-Kette relativ zum Eltern-Handle und die Endpfad-Prüfung (Issue #45)' {
        $help = Get-Help $script:ScriptPath -Full | Out-String
        $help | Should -Match 'Eltern-Handle'
        $help | Should -Match 'GetFinalPathNameByHandle'
        $help | Should -Match 'erst nach'
    }
}
