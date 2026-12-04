# Pester-5-Tests: Datenbank-Schritte des Gesamtinstallers (lib/sql.ps1); Invoke-SqlBatch ist gemockt.

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'lib' 'sql.ps1')
    $script:TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('sfam-deploysql-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $script:TempDir 'migrations') -Force | Out-Null
}

AfterAll { Remove-Item -LiteralPath $script:TempDir -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'New-IntegratedConnectionString' {
    It 'nutzt Integrated Security, TLS und kein Passwort' {
        $cs = New-IntegratedConnectionString -Server 'sql.beispiel.test,1433' -Database 'FileAuditDb'
        $cs | Should -Match 'Integrated Security=True'
        $cs | Should -Match 'Encrypt=True'
        $cs | Should -Match 'TrustServerCertificate=False'
        $cs | Should -Not -Match '(?i)password|pwd|user id'
    }

    It 'lehnt Werte mit Trennzeichen ab' {
        { New-IntegratedConnectionString -Server 'a;Password=x' -Database 'd' } | Should -Throw
        { New-IntegratedConnectionString -Server 'a' -Database "d'" } | Should -Throw
    }
}

Describe 'Split-SqlBatches' {
    It 'trennt an GO-Zeilen ohne Rücksicht auf Groß-/Kleinschreibung und verwirft leere Batches' {
        $b = Split-SqlBatches -Text "SELECT 1;`r`nGO`r`n`r`ngo -- Kommentar`nSELECT 2;`n  GO  `n"
        $b.Count | Should -Be 2
        $b[0] | Should -Match 'SELECT 1'
        $b[1] | Should -Match 'SELECT 2'
    }

    It 'trennt nicht an GO innerhalb eines Blockkommentars (wie sqlcmd)' {
        $b = Split-SqlBatches -Text "SELECT 1;`nGO`n/*`nSELECT 2;`nGO`n*/`nSELECT 3;`nGO"
        $b.Count | Should -Be 2
        $b[1] | Should -Match 'SELECT 3'
    }

    It 'wertet Kommentarzeichen in Zeichenketten und Zeilenkommentaren nicht als Blockkommentar' {
        $b = Split-SqlBatches -Text "PRINT '/*';`nGO`n-- /* kein Kommentar`nSELECT 2;`nGO`nSELECT 3;"
        $b.Count | Should -Be 3
    }

    It 'trennt nicht an GO innerhalb einer Zeile' {
        (Split-SqlBatches -Text "PRINT 'GO';`nSELECT 1 AS GOAL;").Count | Should -Be 1
    }
}

Describe 'Invoke-SqlScriptFile' {
    It 'führt alle Batches eines Skripts über eine einzige Verbindung aus (USE wirkt wie bei sqlcmd fort)' {
        $f = Join-Path $script:TempDir 'skript.sql'
        Set-Content -LiteralPath $f -Value "USE FileAuditDb;`nGO`nCREATE TABLE x (a INT);`nGO"
        Mock Invoke-SqlBatchesOnConnection { }
        Invoke-SqlScriptFile -ConnectionString 'c' -Path $f
        Should -Invoke Invoke-SqlBatchesOnConnection -Times 1 -Exactly -ParameterFilter { $Batches.Count -eq 2 -and $Batches[0] -match 'USE FileAuditDb' }
    }
}

Describe 'Get-DeploymentSqlScripts' {
    It 'liefert init-database.sql zuerst und die Migrationen nach Namen sortiert' {
        Set-Content -LiteralPath (Join-Path $script:TempDir 'init-database.sql') -Value 'SELECT 1;'
        foreach ($n in '010-b.sql', '002-a.sql', '011-c.sql') { Set-Content -LiteralPath (Join-Path $script:TempDir 'migrations' $n) -Value 'SELECT 1;' }
        $list = Get-DeploymentSqlScripts -SqlRoot $script:TempDir
        ($list | ForEach-Object { Split-Path $_ -Leaf }) | Should -Be @('init-database.sql', '002-a.sql', '010-b.sql', '011-c.sql')
    }

    It 'bricht ohne init-database.sql ab' {
        { Get-DeploymentSqlScripts -SqlRoot (Join-Path $script:TempDir 'fehlt') } | Should -Throw '*init-database.sql*'
    }
}

Describe 'Grant-WindowsLoginRole' {
    It 'übergibt Login und Rolle nur als Parameter, nie im SQL-Text' {
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Changed = $false }) }
        $changed = Grant-WindowsLoginRole -MasterConnectionString 'm' -DatabaseConnectionString 'd' -Database 'FileAuditDb' `
            -Login 'BEISPIEL\sfam-web$' -Role role_webapp
        $changed | Should -BeFalse
        Should -Invoke Invoke-SqlBatch -Times 2 -Exactly
        Should -Invoke Invoke-SqlBatch -ParameterFilter { $Sql -notmatch 'sfam-web' -and $Parameters.Login -eq 'BEISPIEL\sfam-web$' } -Times 2 -Exactly
        Should -Invoke Invoke-SqlBatch -ParameterFilter { $ConnectionString -eq 'm' -and $Sql -match 'FROM WINDOWS' } -Times 1 -Exactly
        Should -Invoke Invoke-SqlBatch -ParameterFilter { $ConnectionString -eq 'd' -and $Parameters.Role -eq 'role_webapp' } -Times 1 -Exactly
    }

    It 'meldet eine Änderung, wenn ein Schritt etwas angelegt hat' {
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Changed = $true }) } -ParameterFilter { $Sql -match 'CREATE USER' }
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Changed = $false }) }
        Grant-WindowsLoginRole -MasterConnectionString 'm' -DatabaseConnectionString 'd' -Database 'FileAuditDb' -Login 'B\x$' -Role role_watcher | Should -BeTrue
    }

    It 'lässt nur die beiden Anwendungsrollen zu' {
        { Grant-WindowsLoginRole -MasterConnectionString 'm' -DatabaseConnectionString 'd' -Database 'x' -Login 'B\x$' -Role db_owner } | Should -Throw
    }
}

Describe 'Register-FileServerRow' {
    BeforeEach {
        $script:Share = [pscustomobject]@{ UncPath = '\\FS1\daten'; LocalPath = 'D:\Daten'; Name = 'daten' }
    }

    It 'ändert nichts, wenn Zeile, Bindung, Aktivierung und Freigaben stimmen' {
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Id = 7; DbPrincipal = 'B\sfam-watcher$'; ExpectedDbPrincipal = 'B\sfam-watcher$'; IsEnabled = $true }) } -ParameterFilter { $Sql -match '^\s*SELECT Id, DbPrincipal' }
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Changed = $false }) }
        $changes = Register-FileServerRow -DatabaseConnectionString 'd' -MachineName 'FS1' -DisplayName 'FS1' -Login 'B\sfam-watcher$' -Shares @($script:Share)
        $changes.Count | Should -Be 0
        Should -Invoke Invoke-SqlBatch -ParameterFilter { $Sql -match 'usp_Admin_BindServerPrincipal' } -Times 0 -Exactly
    }

    It 'bindet eine an einen anderen Login gebundene Zeile über usp_Admin_BindServerPrincipal neu' {
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Id = 7; DbPrincipal = 'alter_login'; ExpectedDbPrincipal = 'alter_login'; IsEnabled = $true }) } -ParameterFilter { $Sql -match '^\s*SELECT Id, DbPrincipal' }
        Mock Invoke-SqlBatch { , @() } -ParameterFilter { $Sql -match 'usp_Admin_BindServerPrincipal' }
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Changed = $false }) }
        $changes = Register-FileServerRow -DatabaseConnectionString 'd' -MachineName 'FS1' -DisplayName 'FS1' -Login 'B\sfam-watcher$' -Shares @($script:Share)
        $changes | Should -Contain 'Server FS1 an B\sfam-watcher$ gebunden'
        Should -Invoke Invoke-SqlBatch -ParameterFilter { $Sql -match 'usp_Admin_BindServerPrincipal' -and $Parameters.Id -eq 7 -and $Parameters.Login -eq 'B\sfam-watcher$' } -Times 1 -Exactly
    }

    It 'legt eine fehlende Zeile mit erwartetem Login an und ergänzt die Freigabe' {
        Mock Invoke-SqlBatch { , @() } -ParameterFilter { $Sql -match '^\s*SELECT Id, DbPrincipal' }
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Id = 9; DbPrincipal = $null; ExpectedDbPrincipal = 'B\sfam-watcher$'; IsEnabled = $true }) } -ParameterFilter { $Sql -match 'INSERT INTO dbo.MonitoredServers' }
        Mock Invoke-SqlBatch { , @([pscustomobject]@{ Changed = $true }) } -ParameterFilter { $Sql -match 'MonitoredShares' }
        $changes = Register-FileServerRow -DatabaseConnectionString 'd' -MachineName 'FS1' -DisplayName 'FS1' -Login 'B\sfam-watcher$' -Shares @($script:Share)
        $changes | Should -Contain 'Server-Zeile FS1 angelegt'
        $changes | Should -Contain 'Freigabe \\FS1\daten angelegt'
        Should -Invoke Invoke-SqlBatch -ParameterFilter { $Sql -match 'usp_Admin_BindServerPrincipal' } -Times 0 -Exactly
    }
}
