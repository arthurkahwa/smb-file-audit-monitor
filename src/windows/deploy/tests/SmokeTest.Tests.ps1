# Pester-5-Tests: Rauchtest smoke-test.ps1 (Lauf-Id, Pfade, Reihenfolge der Dateioperationen)

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'smoke-test.ps1')
}

Describe 'New-SmokeRunId' {
    It 'formatiert UTC als yyyyMMdd-HHmmss' {
        New-SmokeRunId -Now ([datetime]::new(2026, 10, 22, 15, 16, 44, [System.DateTimeKind]::Utc)) | Should -BeExactly '20261022-151644'
    }

    It 'rechnet eine Ortszeit in UTC um' {
        $local = [datetime]::new(2026, 10, 22, 15, 16, 44, [System.DateTimeKind]::Utc).ToLocalTime()
        New-SmokeRunId -Now $local | Should -BeExactly '20261022-151644'
    }
}

Describe 'Get-SmokePaths' {
    It 'bildet alle Pfade unter Freigabe\_smoke\Lauf-Id' {
        $p = Get-SmokePaths -SharePath '\\srv\freigabe\' -RunId '20261022-151644'
        $p.Base | Should -BeExactly '\\srv\freigabe\_smoke\20261022-151644'
        $p.File | Should -BeExactly '\\srv\freigabe\_smoke\20261022-151644\rauchtest.txt'
        $p.Renamed | Should -BeExactly '\\srv\freigabe\_smoke\20261022-151644\rauchtest-umbenannt.txt'
        $p.Folder | Should -BeExactly '\\srv\freigabe\_smoke\20261022-151644\ordner'
        $p.Moved | Should -BeExactly '\\srv\freigabe\_smoke\20261022-151644\ordner\rauchtest-verschoben.txt'
    }

    It 'lehnt Pfade ohne UNC-Form ab (<Path>)' -TestCases @(
        @{ Path = 'C:\Shares\freigabe' }, @{ Path = 'srv\freigabe' }, @{ Path = '\\srv' }, @{ Path = '\\srv\' }, @{ Path = '' }
    ) {
        param($Path)
        { Get-SmokePaths -SharePath $Path -RunId '20261022-151644' } | Should -Throw '*UNC*'
    }

    It 'lehnt eine ungültige Lauf-Id ab' {
        { Get-SmokePaths -SharePath '\\srv\freigabe' -RunId '..\..\x' } | Should -Throw '*Lauf-Id*'
    }
}

Describe 'Invoke-SmokeTest' {
    BeforeEach {
        $script:Calls = New-Object System.Collections.Generic.List[string]
        Mock Test-Path { $false }
        Mock New-Item { $script:Calls.Add("New-Item $Path") }
        Mock Set-Content { $script:Calls.Add("Set-Content $LiteralPath") }
        Mock Add-Content { $script:Calls.Add("Add-Content $LiteralPath") }
        Mock Rename-Item { $script:Calls.Add("Rename-Item $LiteralPath -> $NewName") }
        Mock Move-Item { $script:Calls.Add("Move-Item $LiteralPath -> $Destination") }
        Mock Remove-Item { $script:Calls.Add("Remove-Item $LiteralPath") }
        Mock Start-Sleep { }
        Mock Write-Host { }
    }

    It 'führt die Operationen in der richtigen Reihenfolge aus' {
        $null = Invoke-SmokeTest -SharePath '\\srv\freigabe' -RunId '20261022-151644' -PauseSeconds 3
        $b = '\\srv\freigabe\_smoke\20261022-151644'
        $script:Calls | Should -Be @(
            "New-Item $b",
            "Set-Content $b\rauchtest.txt",
            "Add-Content $b\rauchtest.txt",
            "Rename-Item $b\rauchtest.txt -> rauchtest-umbenannt.txt",
            "New-Item $b\ordner",
            "Move-Item $b\rauchtest-umbenannt.txt -> $b\ordner\rauchtest-verschoben.txt",
            "Remove-Item $b\ordner\rauchtest-verschoben.txt"
        )
    }

    It 'wartet zwischen den Operationen die angegebene Zeit' {
        $null = Invoke-SmokeTest -SharePath '\\srv\freigabe' -RunId '20261022-151644' -PauseSeconds 7
        Should -Invoke Start-Sleep -Times 5 -Exactly -ParameterFilter { $Seconds -eq 7 }
    }

    It 'liefert Lauf-Id, Basis und die im Ledger erwarteten Aktionen' {
        $r = Invoke-SmokeTest -SharePath '\\srv\freigabe' -RunId '20261022-151644' -PauseSeconds 1
        $r.RunId | Should -Be '20261022-151644'
        $r.BasePath | Should -Be '\\srv\freigabe\_smoke\20261022-151644'
        $r.ExpectedActions | Should -Be @('Create', 'Create', 'Update', 'Rename', 'Create', 'Move', 'Delete')
    }

    It 'gibt die erwarteten Einträge mit Move und Matched auch für Ordner aus (#57)' {
        $null = Invoke-SmokeTest -SharePath '\\srv\freigabe' -RunId '20261022-151644' -PauseSeconds 1
        Should -Invoke Write-Host -ParameterFilter { "$Object" -match 'Move .*rauchtest-verschoben.*alter Pfad' }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { "$Object" -match 'Inferred|NoSubject' }
        Should -Invoke Write-Host -ParameterFilter { "$Object" -match 'Alle Einträge Matched' }
        Should -Invoke Write-Host -ParameterFilter { "$Object" -match '#57' }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { "$Object" -match 'Delete und Create' }
    }

    It 'bricht ab, wenn das Laufverzeichnis schon existiert' {
        Mock Test-Path { $true }
        { Invoke-SmokeTest -SharePath '\\srv\freigabe' -RunId '20261022-151644' -PauseSeconds 1 } | Should -Throw '*existiert*'
        Should -Invoke New-Item -Times 0 -Exactly
    }
}
