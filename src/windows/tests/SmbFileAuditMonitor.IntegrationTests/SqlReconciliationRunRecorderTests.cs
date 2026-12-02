using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Reconciliation;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// <c>usp_Watcher_RecordReconciliationScan</c> unter einem echten <c>role_watcher</c>-Login (Issue #24): nur für den
/// gebundenen, aktivierten Server und dessen Freigaben, validierte Werte, kein direkter Tabellenzugriff.
/// </summary>
[Collection(SqlCollection.Name)]
public class SqlReconciliationRunRecorderTests(SqlServerFixture db) : IAsyncLifetime
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);

    private string _watcher = string.Empty;

    public async Task InitializeAsync() => _watcher = await WatcherLogin.EnsureAsync(db.ConnectionString);

    public Task DisposeAsync() => Task.CompletedTask;

    private async Task<(Guid Instance, int ServerId, int ShareId)> NewServerAsync(bool enabled, string? principal = WatcherLogin.DefaultName)
    {
        var instance = Guid.NewGuid();
        var serverId = await db.ScalarAsync<int>("""
            INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, IsEnabled, RegisteredOn, DbPrincipal)
            OUTPUT inserted.Id VALUES (CONVERT(NVARCHAR(36), NEWID()), @i, N'x', @e, SYSUTCDATETIME(), @p)
            """, ("@i", instance), ("@e", enabled), ("@p", principal));
        var shareId = await db.ScalarAsync<int>($"""
            INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, CreatedOn)
            OUTPUT inserted.Id VALUES ({serverId}, N'\\X\R{Guid.NewGuid():N}', N'D:\Recon', N'Recon', SYSUTCDATETIME())
            """);
        return (instance, serverId, shareId);
    }

    private static ReconciliationRunRecord Run(int shareId, ReconciliationRunStatus status = ReconciliationRunStatus.Completed,
        string? error = null, ReconciliationScanType type = ReconciliationScanType.Startup) =>
        new(shareId, T0, T0.AddSeconds(5), type, 120, 3, status, error);

    [Fact]
    public async Task EigenerAktivierterServer_Satz_wirdGeschrieben_mitServerAusDerInstanz()
    {
        var (instance, serverId, shareId) = await NewServerAsync(enabled: true);

        await new SqlReconciliationRunRecorder(_watcher, instance).RecordAsync(
            Run(shareId, ReconciliationRunStatus.Failed, "Security-Log: IOException", ReconciliationScanType.GapFill), CancellationToken.None);

        Assert.Equal(serverId, await db.ScalarAsync<int>("SELECT MonitoredServerId FROM dbo.ReconciliationScanRecords WHERE MonitoredShareId = @s", ("@s", shareId)));
        Assert.Equal("GapFill|Failed|120|3|Security-Log: IOException", await db.ScalarAsync<string>(
            "SELECT CONCAT(ScanType, '|', Status, '|', FilesScanned, '|', DiscrepanciesFound, '|', Error) FROM dbo.ReconciliationScanRecords WHERE MonitoredShareId = @s", ("@s", shareId)));
        Assert.Equal(T0.AddSeconds(5), await db.ScalarAsync<DateTime>("SELECT CompletedOn FROM dbo.ReconciliationScanRecords WHERE MonitoredShareId = @s", ("@s", shareId)));
    }

    [Theory]
    [InlineData(false, WatcherLogin.DefaultName)]    // deaktiviert
    [InlineData(true, "anderer_login")]              // an fremden Login gebunden
    [InlineData(true, null)]                         // nicht gebunden
    public async Task ServerNichtFreigegebenOderFremd_Fehler50003_nichtsGeschrieben(bool enabled, string? principal)
    {
        var (instance, _, shareId) = await NewServerAsync(enabled, principal);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlReconciliationRunRecorder(_watcher, instance).RecordAsync(Run(shareId), CancellationToken.None));

        Assert.Equal(50003, ex.Number);
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.ReconciliationScanRecords WHERE MonitoredShareId = @s", ("@s", shareId)));
    }

    [Fact]
    public async Task FremdeInstanzId_UndFreigabeEinesAnderenServers_Fehler50003()
    {
        var own = await NewServerAsync(enabled: true);
        var foreign = await NewServerAsync(enabled: true);

        var wrongInstance = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlReconciliationRunRecorder(_watcher, Guid.NewGuid()).RecordAsync(Run(own.ShareId), CancellationToken.None));
        var wrongShare = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlReconciliationRunRecorder(_watcher, own.Instance).RecordAsync(Run(foreign.ShareId), CancellationToken.None));

        Assert.Equal(50003, wrongInstance.Number);
        Assert.Equal(50003, wrongShare.Number);
    }

    [Theory]
    [InlineData("Unbekannt", "Completed", 1, 1)]
    [InlineData("Startup", "Running", 1, 1)]
    [InlineData("Startup", "Completed", -1, 1)]
    [InlineData("Startup", "Completed", 1, -1)]
    public async Task UngueltigeWerte_Fehler50013(string type, string status, int files, int discrepancies)
    {
        var (instance, _, shareId) = await NewServerAsync(enabled: true);

        var ex = await Assert.ThrowsAsync<SqlException>(() => Exec(instance, shareId, T0, T0.AddSeconds(1), type, files, discrepancies, status));

        Assert.Equal(50013, ex.Number);
    }

    [Fact]
    public async Task EndeVorBeginn_Fehler50013()
    {
        var (instance, _, shareId) = await NewServerAsync(enabled: true);

        var ex = await Assert.ThrowsAsync<SqlException>(() => Exec(instance, shareId, T0, T0.AddSeconds(-1), "Startup", 1, 1, "Completed"));

        Assert.Equal(50013, ex.Number);
    }

    [Fact]
    public async Task LoginOhneWatcherRolle_Fehler50011()
    {
        var noRole = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.NoRoleName, role: null);
        await db.ScalarAsync<int>($"GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_RecordReconciliationScan TO {WatcherLogin.NoRoleName}; SELECT 0");
        var (instance, _, shareId) = await NewServerAsync(enabled: true, principal: WatcherLogin.NoRoleName);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlReconciliationRunRecorder(noRole, instance).RecordAsync(Run(shareId), CancellationToken.None));

        Assert.Equal(50011, ex.Number);
    }

    [Fact]
    public async Task LangerFehlertext_wirdVorDemAufrufBegrenzt()
    {
        var (instance, _, shareId) = await NewServerAsync(enabled: true);

        await new SqlReconciliationRunRecorder(_watcher, instance).RecordAsync(
            Run(shareId, ReconciliationRunStatus.Failed, new string('x', 2_000)), CancellationToken.None);

        Assert.Equal(500, await db.ScalarAsync<int>("SELECT CAST(LEN(Error) AS INT) FROM dbo.ReconciliationScanRecords WHERE MonitoredShareId = @s", ("@s", shareId)));
    }

    private async Task Exec(Guid instance, int shareId, DateTime started, DateTime completed, string type, int files, int discrepancies, string status)
    {
        await using var connection = new SqlConnection(_watcher);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand("dbo.usp_Watcher_RecordReconciliationScan", connection) { CommandType = System.Data.CommandType.StoredProcedure };
        cmd.Parameters.AddWithValue("@InstanceId", instance);
        cmd.Parameters.AddWithValue("@ShareId", shareId);
        cmd.Parameters.AddWithValue("@StartedOn", started);
        cmd.Parameters.AddWithValue("@CompletedOn", completed);
        cmd.Parameters.AddWithValue("@ScanType", type);
        cmd.Parameters.AddWithValue("@FilesScanned", files);
        cmd.Parameters.AddWithValue("@DiscrepanciesFound", discrepancies);
        cmd.Parameters.AddWithValue("@Status", status);
        await cmd.ExecuteNonQueryAsync();
    }
}
