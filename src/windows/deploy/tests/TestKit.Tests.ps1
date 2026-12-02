# Pester-5-Tests: Testkit-Dateien (keine Umgebungswerte, Windows PowerShell 5.1, SQL-Skripte, Manifest nicht versioniert)

BeforeAll {
    $script:DeployDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:RepoRoot = (Resolve-Path (Join-Path $script:DeployDir '..' '..' '..')).Path
    $script:KitScripts = @('install-lab.ps1', 'smoke-test.ps1', 'verify-smoke-test.ps1', 'lab.manifest.example.psd1') |
        ForEach-Object { Join-Path $script:DeployDir $_ }
    $script:CodeFiles = @(Get-ChildItem -LiteralPath $script:DeployDir -Recurse -File -Include '*.ps1', '*.psd1', '*.sql', '*.sh' |
        Where-Object { $_.FullName -notlike (Join-Path $script:DeployDir 'tests' '*') })

    # Typografische Anführungszeichen (als Zeichencodes, damit diese Datei selbst frei davon bleibt)
    $script:TypographicQuotes = '[' + (-join (@(0x2018, 0x2019, 0x201A, 0x201C, 0x201D, 0x201E, 0x00AB, 0x00BB) | ForEach-Object { [char]$_ })) + ']'

    function Get-BatchesWithStatements([string]$Path) {
        $text = [System.IO.File]::ReadAllText($Path)
        $batches = [regex]::Split($text, '(?im)^\s*GO\s*$')
        foreach ($b in $batches) {
            $code = [regex]::Replace($b, '(?m)--.*$', '').Trim()
            if ($code -and $code -notmatch '^(?is)USE\s+\S+;?$') { $b }
        }
    }
}

Describe 'Testkit-Skripte' {
    It '<_> existiert' -TestCases @('install-lab.ps1', 'smoke-test.ps1', 'verify-smoke-test.ps1', 'lab.manifest.example.psd1',
                                    'sql/lab-prepare-watcher.sql', 'sql/smoke-ledger-rows.sql', 'tools/labsql.sh', 'README.md') {
        Join-Path $script:DeployDir $_ | Should -Exist
    }

    It 'sind UTF-8 mit BOM (Windows PowerShell 5.1)' {
        foreach ($f in $script:KitScripts) {
            $bytes = [System.IO.File]::ReadAllBytes($f)
            ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeTrue -Because $f
        }
    }

    It 'enthalten keine typografischen Anführungszeichen' {
        foreach ($f in $script:KitScripts) {
            [System.IO.File]::ReadAllText($f) | Should -Not -Match $script:TypographicQuotes -Because $f
        }
    }

    It 'parsen fehlerfrei' {
        foreach ($f in $script:KitScripts) {
            $tokens = $null; $errors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$errors)
            $errors | Should -HaveCount 0 -Because $f
        }
    }

    It 'verlangen höchstens PowerShell 5.1' {
        foreach ($f in $script:KitScripts | Where-Object { $_ -like '*.ps1' }) {
            [System.IO.File]::ReadAllText($f) | Should -Match '(?m)^#Requires -Version 5\.1' -Because $f
        }
    }
}

Describe 'Keine Umgebungswerte im Code' {
    It '<Name> enthält keine Lab- oder Produktionswerte' -TestCases @(
        Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..') -Recurse -File -Include '*.ps1', '*.psd1', '*.sql', '*.sh' |
            Where-Object { $_.DirectoryName -notlike '*tests*' } | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }
    ) {
        param($Name, $Path)
        $text = [System.IO.File]::ReadAllText($Path)
        $text | Should -Not -Match '(?i)lab\.local'
        $text | Should -Not -Match '(?i)ap-architekten'
        $text | Should -Not -Match '(?i)util0\d'
        $text | Should -Not -Match '(?i)\bLAB\\'
        $text | Should -Not -Match '192\.168\.'
    }
}

Describe 'SQL-Skripte' {
    It '<_> setzt QUOTED_IDENTIFIER in jedem Batch mit Anweisungen' -TestCases @('lab-prepare-watcher.sql', 'smoke-ledger-rows.sql') {
        $batches = @(Get-BatchesWithStatements (Join-Path $script:DeployDir 'sql' $_))
        $batches.Count | Should -BeGreaterThan 0
        foreach ($b in $batches) { $b | Should -Match '(?i)SET QUOTED_IDENTIFIER ON' }
    }

    It 'lab-prepare-watcher.sql nimmt alle Umgebungswerte als sqlcmd-Variablen' {
        $text = [System.IO.File]::ReadAllText((Join-Path $script:DeployDir 'sql' 'lab-prepare-watcher.sql'))
        foreach ($v in 'WATCHER_PW', 'WATCHER_LOGIN', 'MACHINE', 'UNC', 'LOCALPATH', 'SHARE_NAME') { $text | Should -Match ([regex]::Escape('$(' + $v + ')')) }
        $text | Should -Not -Match "N'folderwatcher'"
    }

    It 'smoke-ledger-rows.sql liefert genau die Spalten der Prüfung' {
        $text = [System.IO.File]::ReadAllText((Join-Path $script:DeployDir 'sql' 'smoke-ledger-rows.sql'))
        $text | Should -Match ([regex]::Escape('$(RUNID)'))
        foreach ($c in 'Id', 'Action', 'AttributionState', 'SubjectId', 'ReservedSubject', 'FilePath', 'OldFilePath', 'Timestamp') { $text | Should -Match "\b$c\b" }
        $text | Should -Not -Match '(?i)\bUserName\b|\bDisplayName\b|\bSid\b'
    }
}

Describe 'Lab-Manifest' {
    It 'das echte Manifest ist von git ausgeschlossen, das Beispiel nicht' -Skip:(-not (Get-Command git -ErrorAction SilentlyContinue)) {
        Push-Location $script:RepoRoot
        try {
            & git check-ignore -q 'src/windows/deploy/lab.manifest.psd1'
            $LASTEXITCODE | Should -Be 0
            & git check-ignore -q 'src/windows/deploy/lab.manifest.example.psd1'
            $LASTEXITCODE | Should -Be 1
        }
        finally { Pop-Location }
    }

    It 'das Beispiel enthält nur bekannte Schlüssel und keine Geheimnisse' {
        . (Join-Path $script:DeployDir 'install-lab.ps1')
        { Read-LabManifest -Path (Join-Path $script:DeployDir 'lab.manifest.example.psd1') } | Should -Not -Throw
    }
}
