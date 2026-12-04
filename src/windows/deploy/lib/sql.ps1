# Datenbank-Schritte von install-all.ps1: Schema (init-database.sql + Migrationen), Logins der gMSAs, Server- und
# Freigabe-Zeilen. Verbindung immer mit Integrated Security als ausführendes Konto (Administrator mit sysadmin auf dem
# SQL Server); kein Passwort, kein sqlcmd nötig (System.Data.SqlClient aus .NET Framework).
# Wird von install-all.ps1 per Dot-Sourcing geladen; die Pester-Tests ersetzen Invoke-SqlBatch durch Attrappen.

#Requires -Version 5.1
Set-StrictMode -Version Latest

function Test-SqlIdentifierValue {
    param([string]$Value)
    return -not ([string]::IsNullOrWhiteSpace($Value) -or $Value -match '[;=''"\r\n]')
}

function New-IntegratedConnectionString {
    <# Verbindungszeichenfolge mit Integrated Security, TLS-Pflicht; ohne Passwort. #>
    param(
        [Parameter(Mandatory = $true)][string]$Server,
        [Parameter(Mandatory = $true)][string]$Database,
        [bool]$TrustServerCertificate = $false,
        [string]$ApplicationName = 'SmbFileAuditMonitor'
    )
    foreach ($pair in @(@('Server', $Server), @('Database', $Database), @('ApplicationName', $ApplicationName))) {
        if (-not (Test-SqlIdentifierValue $pair[1])) { throw "Ungültiger Wert für $($pair[0]): '$($pair[1])'." }
    }
    $trust = if ($TrustServerCertificate) { 'True' } else { 'False' }
    return "Server=$Server;Database=$Database;Integrated Security=True;Encrypt=True;TrustServerCertificate=$trust;Application Name=$ApplicationName"
}

function Split-SqlBatches {
    <# Teilt ein T-SQL-Skript an Zeilen, die nur aus GO bestehen (wie sqlcmd); leere Batches entfallen. #>
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $batches = New-Object System.Collections.Generic.List[string]
    $current = New-Object System.Text.StringBuilder
    $depth = 0   # Tiefe verschachtelter Blockkommentare; GO darin trennt nicht (wie sqlcmd)
    foreach ($line in ($Text -split "\r?\n")) {
        $startDepth = $depth
        $inString = $false
        for ($i = 0; $i -lt $line.Length; $i++) {
            $c = $line[$i]
            $n = if ($i + 1 -lt $line.Length) { $line[$i + 1] } else { [char]0 }
            if ($depth -gt 0) {
                if ($c -eq '*' -and $n -eq '/') { $depth--; $i++ }
                elseif ($c -eq '/' -and $n -eq '*') { $depth++; $i++ }
                continue
            }
            if ($inString) { if ($c -eq "'") { $inString = $false }; continue }
            if ($c -eq "'") { $inString = $true; continue }
            if ($c -eq '-' -and $n -eq '-') { break }
            if ($c -eq '/' -and $n -eq '*') { $depth++; $i++ }
        }
        if ($startDepth -eq 0 -and $line -match '^\s*GO\s*(--.*)?$') {
            if ($current.ToString().Trim().Length -gt 0) { $batches.Add($current.ToString()) }
            [void]$current.Clear()
        }
        else { [void]$current.AppendLine($line) }
    }
    if ($current.ToString().Trim().Length -gt 0) { $batches.Add($current.ToString()) }
    return , $batches.ToArray()
}

function Get-DeploymentSqlScripts {
    <# Reihenfolge der Schema-Skripte: init-database.sql, danach migrations\*.sql nach Namen sortiert. #>
    param([Parameter(Mandatory = $true)][string]$SqlRoot)
    $init = Join-Path $SqlRoot 'init-database.sql'
    if (-not (Test-Path -LiteralPath $init -PathType Leaf)) { throw "Schema-Skript fehlt: $init" }
    $list = New-Object System.Collections.Generic.List[string]
    $list.Add($init)
    $migrations = Join-Path $SqlRoot 'migrations'
    if (Test-Path -LiteralPath $migrations -PathType Container) {
        Get-ChildItem -LiteralPath $migrations -Filter '*.sql' -File | Sort-Object Name | ForEach-Object { $list.Add($_.FullName) }
    }
    return , $list.ToArray()
}

function Invoke-SqlBatch {
    <# Führt einen Batch aus; Parameter als Hashtable (Name ohne @). Liefert die Zeilen des ersten Ergebnisses als Objekte. #>
    param(
        [Parameter(Mandatory = $true)][string]$ConnectionString,
        [Parameter(Mandatory = $true)][string]$Sql,
        [hashtable]$Parameters = @{},
        [int]$TimeoutSeconds = 600
    )
    $connection = New-Object System.Data.SqlClient.SqlConnection $ConnectionString
    $messages = New-Object System.Collections.Generic.List[string]
    $handler = [System.Data.SqlClient.SqlInfoMessageEventHandler] { param($s, $e) $messages.Add($e.Message) }
    $connection.add_InfoMessage($handler)
    try {
        $connection.Open()
        $cmd = $connection.CreateCommand()
        $cmd.CommandText = $Sql
        $cmd.CommandTimeout = $TimeoutSeconds
        foreach ($k in $Parameters.Keys) {
            $v = $Parameters[$k]
            if ($null -eq $v) { $v = [DBNull]::Value }
            [void]$cmd.Parameters.AddWithValue('@' + $k, $v)
        }
        $table = New-Object System.Data.DataTable
        $reader = $cmd.ExecuteReader()
        try { $table.Load($reader) } finally { $reader.Dispose() }
        foreach ($m in $messages) { Write-Verbose "[sql] $m" }
        $rows = @()
        foreach ($r in $table.Rows) {
            $o = [ordered]@{}
            foreach ($c in $table.Columns) { $o[$c.ColumnName] = if ($r[$c] -is [DBNull]) { $null } else { $r[$c] } }
            $rows += [pscustomobject]$o
        }
        return , $rows
    }
    finally { $connection.Dispose() }
}

function Invoke-SqlBatchesOnConnection {
    <# Führt die Batches nacheinander über EINE Verbindung aus (Sitzungszustand wie USE bleibt erhalten, wie bei sqlcmd). #>
    param([Parameter(Mandatory = $true)][string]$ConnectionString, [Parameter(Mandatory = $true)][string[]]$Batches, [string]$Name = 'Skript')
    $connection = New-Object System.Data.SqlClient.SqlConnection $ConnectionString
    $handler = [System.Data.SqlClient.SqlInfoMessageEventHandler] { param($s, $e) Write-Verbose "[sql] $($e.Message)" }
    $connection.add_InfoMessage($handler)
    try {
        $connection.Open()
        $i = 0
        foreach ($batch in $Batches) {
            $i++
            $cmd = $connection.CreateCommand()
            $cmd.CommandTimeout = 1800
            $cmd.CommandText = "SET QUOTED_IDENTIFIER ON; SET ANSI_NULLS ON;`r`n" + $batch
            try { [void]$cmd.ExecuteNonQuery() }
            catch { throw "$Name, Batch $($i): $($_.Exception.InnerException.Message)$($_.Exception.Message)" }
            finally { $cmd.Dispose() }
        }
    }
    finally { $connection.Dispose() }
}

function Invoke-SqlScriptFile {
    <# Führt eine Skriptdatei batchweise über eine Verbindung aus (QUOTED_IDENTIFIER/ANSI_NULLS ON wie sqlcmd -I). #>
    param([Parameter(Mandatory = $true)][string]$ConnectionString, [Parameter(Mandatory = $true)][string]$Path)
    $text = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    Invoke-SqlBatchesOnConnection -ConnectionString $ConnectionString -Batches (Split-SqlBatches -Text $text) -Name ([System.IO.Path]::GetFileName($Path))
}

function Install-DatabaseSchema {
    <# Wendet init-database.sql und alle Migrationen an (jedes Skript ist idempotent). #>
    param(
        [Parameter(Mandatory = $true)][string]$MasterConnectionString,
        [Parameter(Mandatory = $true)][string]$SqlRoot
    )
    foreach ($script in (Get-DeploymentSqlScripts -SqlRoot $SqlRoot)) {
        Write-Verbose "[sql] $script"
        Invoke-SqlScriptFile -ConnectionString $MasterConnectionString -Path $script
    }
}

function Grant-WindowsLoginRole {
    <# Windows-Login (gMSA) anlegen, Datenbankbenutzer anlegen, Rolle zuweisen. Liefert $true, wenn sich etwas geändert hat. #>
    param(
        [Parameter(Mandatory = $true)][string]$MasterConnectionString,
        [Parameter(Mandatory = $true)][string]$DatabaseConnectionString,
        [Parameter(Mandatory = $true)][string]$Database,
        [Parameter(Mandatory = $true)][string]$Login,
        [Parameter(Mandatory = $true)][ValidateSet('role_watcher', 'role_webapp')][string]$Role
    )
    $loginSql = @'
DECLARE @changed BIT = 0;
IF SUSER_ID(@Login) IS NULL
BEGIN
    DECLARE @s NVARCHAR(MAX) = N'CREATE LOGIN ' + QUOTENAME(@Login) + N' FROM WINDOWS WITH DEFAULT_DATABASE = ' + QUOTENAME(@Database);
    EXEC sys.sp_executesql @s;
    SET @changed = 1;
END
SELECT @changed AS Changed;
'@
    $userSql = @'
DECLARE @changed BIT = 0;
DECLARE @s NVARCHAR(MAX);
IF USER_ID(@Login) IS NULL
BEGIN
    SET @s = N'CREATE USER ' + QUOTENAME(@Login) + N' FOR LOGIN ' + QUOTENAME(@Login);
    EXEC sys.sp_executesql @s;
    SET @changed = 1;
END
IF ISNULL(IS_ROLEMEMBER(@Role, @Login), 0) = 0
BEGIN
    SET @s = N'ALTER ROLE ' + QUOTENAME(@Role) + N' ADD MEMBER ' + QUOTENAME(@Login);
    EXEC sys.sp_executesql @s;
    SET @changed = 1;
END
SELECT @changed AS Changed;
'@
    $a = Invoke-SqlBatch -ConnectionString $MasterConnectionString -Sql $loginSql -Parameters @{ Login = $Login; Database = $Database }
    $b = Invoke-SqlBatch -ConnectionString $DatabaseConnectionString -Sql $userSql -Parameters @{ Login = $Login; Role = $Role }
    return ([bool]$a[0].Changed -or [bool]$b[0].Changed)
}

function Register-FileServerRow {
    <#
        Server-Zeile des Dateiservers: anlegen (aktiviert, ExpectedDbPrincipal = Watcher-Login) oder an den Watcher-Login
        binden (usp_Admin_BindServerPrincipal, protokolliert in AppAuditLog), danach die Freigaben ergänzen.
        Liefert die Liste der Änderungen (leer = nichts geändert).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$DatabaseConnectionString,
        [Parameter(Mandatory = $true)][string]$MachineName,
        [Parameter(Mandatory = $true)][string]$DisplayName,
        [Parameter(Mandatory = $true)][string]$Login,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Shares
    )
    $changes = New-Object System.Collections.Generic.List[string]
    $row = Invoke-SqlBatch -ConnectionString $DatabaseConnectionString -Parameters @{ Machine = $MachineName } -Sql @'
SELECT Id, DbPrincipal, ExpectedDbPrincipal, IsEnabled FROM dbo.MonitoredServers WHERE MachineName = @Machine;
'@
    if (@($row).Count -eq 0) {
        $row = Invoke-SqlBatch -ConnectionString $DatabaseConnectionString -Parameters @{ Machine = $MachineName; Display = $DisplayName; Login = $Login } -Sql @'
SET XACT_ABORT ON;
BEGIN TRANSACTION;
INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, IsEnabled, RegisteredOn, ExpectedDbPrincipal)
VALUES (@Machine, NEWID(), @Display, 1, SYSUTCDATETIME(), @Login);
DECLARE @Id INT = CAST(SCOPE_IDENTITY() AS INT);
INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result)
VALUES (ORIGINAL_LOGIN(), N'ServerPrepared', N'Server', CAST(@Id AS NVARCHAR(50)), N'Installer: Server vorbereitet, Login erwartet', N'Success');
COMMIT TRANSACTION;
SELECT @Id AS Id, CAST(NULL AS NVARCHAR(256)) AS DbPrincipal, @Login AS ExpectedDbPrincipal, CAST(1 AS BIT) AS IsEnabled;
'@
        $changes.Add("Server-Zeile $MachineName angelegt")
    }
    $server = @($row)[0]
    $bound = [string]$server.DbPrincipal
    $expected = [string]$server.ExpectedDbPrincipal
    $needsBind = ($bound -and $bound -ne $Login) -or (-not $bound -and $expected -ne $Login)
    if ($needsBind) {
        [void](Invoke-SqlBatch -ConnectionString $DatabaseConnectionString -Parameters @{ Id = [int]$server.Id; Login = $Login } -Sql @'
EXEC dbo.usp_Admin_BindServerPrincipal @MonitoredServerId = @Id, @DbPrincipal = @Login;
'@)
        $changes.Add("Server $MachineName an $Login gebunden")
    }
    if (-not [bool]$server.IsEnabled) {
        [void](Invoke-SqlBatch -ConnectionString $DatabaseConnectionString -Parameters @{ Id = [int]$server.Id } -Sql @'
UPDATE dbo.MonitoredServers SET IsEnabled = 1 WHERE Id = @Id;
INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result)
VALUES (ORIGINAL_LOGIN(), N'ServerEnabled', N'Server', CAST(@Id AS NVARCHAR(50)), N'Installer: Server aktiviert', N'Success');
'@)
        $changes.Add("Server $MachineName aktiviert")
    }
    foreach ($share in $Shares) {
        $r = Invoke-SqlBatch -ConnectionString $DatabaseConnectionString -Parameters @{
            Id = [int]$server.Id; Unc = $share.UncPath; LocalPath = $share.LocalPath; Name = $share.Name } -Sql @'
DECLARE @changed BIT = 0;
IF NOT EXISTS (SELECT 1 FROM dbo.MonitoredShares WHERE MonitoredServerId = @Id AND UncPath = @Unc)
BEGIN
    INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, IsEnabled, IncludeSubdirectories, ExcludePatterns, CreatedOn)
    VALUES (@Id, @Unc, @LocalPath, @Name, 1, 1, NULL, SYSUTCDATETIME());
    SET @changed = 1;
END
SELECT @changed AS Changed;
'@
        if ([bool]$r[0].Changed) { $changes.Add("Freigabe $($share.UncPath) angelegt") }
    }
    return , $changes.ToArray()
}

function Get-ServerHeartbeat {
    <# Letzter Heartbeat (UTC) und Bindung der Server-Zeile; $null, wenn es keine Zeile gibt. #>
    param([Parameter(Mandatory = $true)][string]$DatabaseConnectionString, [Parameter(Mandatory = $true)][string]$MachineName)
    $row = Invoke-SqlBatch -ConnectionString $DatabaseConnectionString -Parameters @{ Machine = $MachineName } -Sql @'
SELECT Id, LastHeartbeatOn, DbPrincipal, IsEnabled, SYSUTCDATETIME() AS NowUtc FROM dbo.MonitoredServers WHERE MachineName = @Machine;
'@
    if (@($row).Count -eq 0) { return $null }
    return @($row)[0]
}
