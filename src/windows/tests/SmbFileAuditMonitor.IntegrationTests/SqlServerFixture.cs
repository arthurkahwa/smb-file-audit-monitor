using Microsoft.Data.SqlClient;
using Testcontainers.MsSql;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Startet einmal pro Testlauf SQL Server 2022 (auf util02, siehe <c>src/windows/tools/util02-docker.sh</c>)
/// und spielt <c>src/windows/sql/init-database.sql</c> unverändert ein.
/// </summary>
public sealed class SqlServerFixture : IAsyncLifetime
{
    private readonly MsSqlContainer _container = SqlTestContainer.Create();

    /// <summary>Verbindung zur Datenbank <c>FileAuditDb</c>.</summary>
    public string ConnectionString { get; private set; } = string.Empty;

    /// <summary>Id des Test-Dateiservers in <c>MonitoredServers</c> (aktiviert, gebunden an den Login der Tests).</summary>
    public int ServerId { get; private set; }

    /// <summary>Id der Test-Freigabe in <c>MonitoredShares</c>.</summary>
    public int ShareId { get; private set; }

    public async Task InitializeAsync()
    {
        await _container.StartAsync();

        var master = SqlTestContainer.Master(_container);
        await SqlScript.RunAsync(master.ConnectionString, "init-database.sql");

        master.InitialCatalog = "FileAuditDb";
        ConnectionString = master.ConnectionString;

        ServerId = await ScalarAsync<int>("""
            INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, RegisteredOn, DbPrincipal)
            OUTPUT inserted.Id VALUES (N'FS01', NEWID(), N'Testserver', SYSUTCDATETIME(), ORIGINAL_LOGIN())
            """);
        ShareId = await ScalarAsync<int>($"""
            INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, CreatedOn)
            OUTPUT inserted.Id VALUES ({ServerId}, N'\\FS01\Finance', N'D:\Shares\Finance', N'Finance', SYSUTCDATETIME())
            """);
    }

    public Task DisposeAsync() => _container.DisposeAsync().AsTask();

    /// <summary>Führt eine Abfrage mit Einzelwert aus.</summary>
    public async Task<T> ScalarAsync<T>(string sql, params (string Name, object? Value)[] parameters)
    {
        await using var connection = new SqlConnection(ConnectionString);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(sql, connection);
        foreach (var (name, value) in parameters)
            cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return (T)(await cmd.ExecuteScalarAsync())!;
    }
}

/// <summary>Gemeinsamer Container für alle SQL-Tests.</summary>
[CollectionDefinition(Name)]
public sealed class SqlCollection : ICollectionFixture<SqlServerFixture>
{
    public const string Name = "SQL Server";
}
