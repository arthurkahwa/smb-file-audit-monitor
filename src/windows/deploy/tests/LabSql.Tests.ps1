# Pester-5-Tests: tools/labsql.sh (SQL-Skript per SSH und Container ausführen) mit gefälschtem ssh und docker

BeforeAll {
    $script:LabSql = Join-Path $PSScriptRoot '..' 'tools' 'labsql.sh'
    $script:Bash = Get-Command bash -ErrorAction SilentlyContinue

    $script:TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('sfam-labsql-' + [guid]::NewGuid().ToString('N'))
    $script:FakeBin = Join-Path $script:TempDir 'bin'
    New-Item -ItemType Directory -Path $script:FakeBin -Force | Out-Null

    # ssh: Host und Befehl protokollieren, Befehl lokal ausführen (wie die entfernte Shell)
    $ssh = Join-Path $script:FakeBin 'ssh'
    [System.IO.File]::WriteAllText($ssh, @'
#!/usr/bin/env bash
printf '%s\n' "$1" > "$FAKE_OUT/ssh-host"
shift
printf '%s' "$*" > "$FAKE_OUT/ssh-command"
exec bash -c "$*"
'@)
    # docker: Argumente zeilenweise, Umgebung und Standardeingabe protokollieren
    $docker = Join-Path $script:FakeBin 'docker'
    [System.IO.File]::WriteAllText($docker, @'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$FAKE_OUT/docker-args"
printf '%s' "$SQLCMDPASSWORD" > "$FAKE_OUT/docker-sqlcmdpassword"
printf '%s' "${WATCHER_PW:-}" > "$FAKE_OUT/docker-watcher-pw"
cat > "$FAKE_OUT/docker-stdin"
'@)
    if ($script:Bash) { & chmod +x $ssh $docker }

    $script:EnvFile = Join-Path $script:TempDir 'test.env'
    [System.IO.File]::WriteAllText($script:EnvFile, "SQL_PASSWORD=geheim-sa`nSQL_USER=sa`nSQL_DATABASE=FileAuditDb`nSQL_PORT=1433`nLAB_WATCHER_PW=geheim-watcher`n")
    $script:SqlFile = Join-Path $script:TempDir 'abfrage.sql'
    [System.IO.File]::WriteAllText($script:SqlFile, "SELECT 1;`nGO`n")

    function Invoke-LabSql([string[]]$Arguments, [hashtable]$Environment = @{}) {
        $out = Join-Path $script:TempDir ([guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $out | Out-Null
        $envArgs = @("PATH=$($script:FakeBin):$env:PATH", "FAKE_OUT=$out", "HOME=$env:HOME")
        foreach ($k in $Environment.Keys) { $envArgs += "$k=$($Environment[$k])" }
        $stderr = Join-Path $out 'stderr'
        $stdout = & env -i @envArgs bash $script:LabSql @Arguments 2> $stderr
        return [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Out      = $out
            Stdout   = ($stdout -join "`n")
            Stderr   = (Get-Content -LiteralPath $stderr -Raw -ErrorAction SilentlyContinue)
        }
    }
    function Get-Out($Result, [string]$Name) {
        $p = Join-Path $Result.Out $Name
        if (Test-Path -LiteralPath $p) { return [System.IO.File]::ReadAllText($p) }
        return $null
    }
}

AfterAll {
    if (Test-Path -LiteralPath $script:TempDir) { Remove-Item -LiteralPath $script:TempDir -Recurse -Force }
}

Describe 'labsql.sh' -Skip:($IsWindows -or -not (Get-Command bash -ErrorAction SilentlyContinue)) {
    It 'führt das Skript über den angegebenen SSH-Host aus' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, $script:SqlFile)
        $r.ExitCode | Should -Be 0 -Because $r.Stderr
        (Get-Out $r 'ssh-host').Trim() | Should -Be 'testhost'
    }

    It 'nimmt den SSH-Host aus LABSQL_SSH_HOST' {
        $r = Invoke-LabSql @('-e', $script:EnvFile, $script:SqlFile) @{ LABSQL_SSH_HOST = 'envhost' }
        $r.ExitCode | Should -Be 0 -Because $r.Stderr
        (Get-Out $r 'ssh-host').Trim() | Should -Be 'envhost'
    }

    It 'bricht ohne SSH-Host ab' {
        $r = Invoke-LabSql @('-e', $script:EnvFile, $script:SqlFile)
        $r.ExitCode | Should -Not -Be 0
        $r.Stderr | Should -Match 'SSH-Host'
    }

    It 'überträgt das Passwort nur über die Standardeingabe, nie in der Befehlszeile' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, $script:SqlFile)
        (Get-Out $r 'ssh-command') | Should -Not -Match 'geheim'
        (Get-Out $r 'docker-args') | Should -Not -Match 'geheim'
        (Get-Out $r 'docker-sqlcmdpassword') | Should -Be 'geheim-sa'
    }

    It 'gibt dem Container nur das SQL-Skript als Eingabe' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, $script:SqlFile)
        (Get-Out $r 'docker-stdin') | Should -Be "SELECT 1;`nGO`n"
    }

    It 'ruft sqlcmd mit -I, -b, -C und tabellarischer Ausgabe auf und liest eine Datei im Container' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, $script:SqlFile)
        $dargs = @((Get-Out $r 'docker-args') -split "`n")
        $dargs | Should -Contain '-I'
        $dargs | Should -Contain '-b'
        $dargs | Should -Contain '-C'
        $dargs | Should -Contain '-W'
        $dargs | Should -Contain '|'
        $dargs | Should -Contain '127.0.0.1,1433'
        $dargs | Should -Contain 'FileAuditDb'
        ($dargs -join ' ') | Should -Match 'mktemp /tmp/\S+\.sql\) && cat > "\$f" && .*sqlcmd "\$@" -i "\$f"'
        ($dargs -join ' ') | Should -Not -Match '/dev/stdin'
    }

    It 'reicht sqlcmd-Variablen durch' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, '-v', 'RUNID=20261022-151644', '-v', 'UNC=\\srv\freigabe x', $script:SqlFile)
        $r.ExitCode | Should -Be 0 -Because $r.Stderr
        $dargs = @((Get-Out $r 'docker-args') -split "`n")
        $dargs | Should -Contain 'RUNID=20261022-151644'
        $dargs | Should -Contain 'UNC=\\srv\freigabe x'
    }

    It 'lehnt ungültige Variablennamen ab' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, '-v', 'A B=1', $script:SqlFile)
        $r.ExitCode | Should -Not -Be 0
        (Get-Out $r 'ssh-host') | Should -BeNullOrEmpty
    }

    It 'übergibt geheime Variablen über die Standardeingabe als Umgebungsvariable' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, '-p', 'WATCHER_PW=LAB_WATCHER_PW', $script:SqlFile)
        $r.ExitCode | Should -Be 0 -Because $r.Stderr
        (Get-Out $r 'ssh-command') | Should -Not -Match 'geheim'
        (Get-Out $r 'docker-args') | Should -Not -Match 'geheim'
        (Get-Out $r 'docker-watcher-pw') | Should -Be 'geheim-watcher'
        @((Get-Out $r 'docker-args') -split "`n") | Should -Contain 'WATCHER_PW'
        (Get-Out $r 'docker-stdin') | Should -Be "SELECT 1;`nGO`n"
    }

    It 'bricht bei fehlender Quellvariable einer geheimen Variablen ab' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, '-p', 'WATCHER_PW=FEHLT', $script:SqlFile)
        $r.ExitCode | Should -Not -Be 0
        $r.Stderr | Should -Match 'FEHLT'
    }

    It 'bricht bei fehlender SQL-Datei ab' {
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $script:EnvFile, (Join-Path $script:TempDir 'fehlt.sql'))
        $r.ExitCode | Should -Not -Be 0
        (Get-Out $r 'ssh-host') | Should -BeNullOrEmpty
    }

    It 'bricht bei fehlenden Zugangsdaten in der env-Datei ab' {
        $leer = Join-Path $script:TempDir 'leer.env'
        [System.IO.File]::WriteAllText($leer, "SQL_USER=sa`n")
        $r = Invoke-LabSql @('-H', 'testhost', '-e', $leer, $script:SqlFile)
        $r.ExitCode | Should -Not -Be 0
        $r.Stderr | Should -Match 'SQL_PASSWORD'
    }
}
