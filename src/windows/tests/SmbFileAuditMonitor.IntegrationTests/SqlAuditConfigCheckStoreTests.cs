using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Watcher;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// <c>usp_Watcher_RecordAuditConfigCheck</c> unter echten Logins (Issue #23): schreibt nur für Freigaben des
/// aktivierten, an den Login gebundenen Servers; <c>FileShareAuditPolicyOk</c> bleibt bei nicht markierten Servern NULL.
/// </summary>
[Collection(SqlCollection.Name)]
public class SqlAuditConfigCheckStoreTests(SqlServerFixture db) : IAsyncLifetime
{
    private const int PermissionDenied = 229;

    private string _watcher = string.Empty;
    private string _other = string.Empty;

    public async Task InitializeAsync()
    {
        _watcher = await WatcherLogin.EnsureAsync(db.ConnectionString);
        _other = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.OtherName);
    }

    public Task DisposeAsync() => Task.CompletedTask;

    private sealed record Setup(Guid InstanceId, int ServerId, int ShareId);

    private async Task<Setup> NewServerAsync(string connection, bool enabled = true, bool flagged = false)
    {
        var instance = Guid.NewGuid();
        var registry = new SqlWatcherRegistry(connection);
        var registration = await registry.RegisterAsync(
            new WatcherIdentity(instance, $"M{Guid.NewGuid():N}"[..20], "Test", "1.0.0", "10.0.0.1"), CancellationToken.None);
        await db.ScalarAsync<int>(
            "UPDATE dbo.MonitoredServers SET IsEnabled = @e, EnableFileShareAuditing = @f WHERE Id = @id; SELECT 0",
            ("@e", enabled), ("@f", flagged), ("@id", registration.MonitoredServerId));
        var share = await db.ScalarAsync<int>($"""
            INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, CreatedOn)
            OUTPUT inserted.Id VALUES ({registration.MonitoredServerId}, N'\\X\S{Guid.NewGuid():N}', N'D:\S', N'S', SYSUTCDATETIME())
            """);
        return new Setup(instance, registration.MonitoredServerId, share);
    }

    private static SaclCheckResult Result(int shareId, bool? fileShare = null, string detail = "Detail") =>
        new(shareId, true, false, true, fileShare, detail);

    private Task<object[]> RowAsync(int shareId) => RowsAsync(shareId, "TOP 1");

    private async Task<object[]> RowsAsync(int shareId, string top)
    {
        await using var connection = new SqlConnection(db.ConnectionString);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand($"""
            SELECT {top} CheckedOn, AuditPolicyOk, SaclPresent, Reachable, FileShareAuditPolicyOk, Detail
            FROM dbo.AuditConfigCheckRecords WHERE MonitoredShareId = @s ORDER BY Id DESC
            """, connection);
        cmd.Parameters.AddWithValue("@s", shareId);
        await using var reader = await cmd.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync(), "Kein Datensatz geschrieben.");
        var values = new object[reader.FieldCount];
        reader.GetValues(values);
        return values;
    }

    private Task<int> CountAsync(int shareId) =>
        db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.AuditConfigCheckRecords WHERE MonitoredShareId = @s", ("@s", shareId));

    [Fact]
    public async Task Aufzeichnung_schreibtFelder_undSetztServerzeit()
    {
        var setup = await NewServerAsync(_watcher);
        var before = await db.ScalarAsync<DateTime>("SELECT SYSUTCDATETIME()");

        await new SqlAuditConfigCheckStore(_watcher, setup.InstanceId)
            .RecordAsync(Result(setup.ShareId, detail: "SACL fehlt."), CancellationToken.None);

        var row = await RowAsync(setup.ShareId);
        Assert.InRange((DateTime)row[0], before.AddSeconds(-1), before.AddMinutes(1));
        Assert.Equal([true, false, true], [(bool)row[1], (bool)row[2], (bool)row[3]]);
        Assert.Equal(DBNull.Value, row[4]);
        Assert.Equal("SACL fehlt.", row[5]);
    }

    [Fact]
    public async Task NichtMarkierterServer_FileSharePolicyWirdNull_auchWennFalscheinGeliefertWird()
    {
        var setup = await NewServerAsync(_watcher, flagged: false);

        await new SqlAuditConfigCheckStore(_watcher, setup.InstanceId)
            .RecordAsync(Result(setup.ShareId, fileShare: false), CancellationToken.None);

        Assert.Equal(DBNull.Value, (await RowAsync(setup.ShareId))[4]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MarkierterServer_FileSharePolicyWirdUebernommen(bool value)
    {
        var setup = await NewServerAsync(_watcher, flagged: true);

        await new SqlAuditConfigCheckStore(_watcher, setup.InstanceId)
            .RecordAsync(Result(setup.ShareId, fileShare: value), CancellationToken.None);

        Assert.Equal(value, (bool)(await RowAsync(setup.ShareId))[4]);
    }

    [Fact]
    public async Task ZweitesErgebnis_wirdAngehaengt_nichtUeberschrieben()
    {
        var setup = await NewServerAsync(_watcher);
        var sut = new SqlAuditConfigCheckStore(_watcher, setup.InstanceId);

        await sut.RecordAsync(Result(setup.ShareId), CancellationToken.None);
        await sut.RecordAsync(Result(setup.ShareId), CancellationToken.None);

        Assert.Equal(2, await CountAsync(setup.ShareId));
    }

    [Fact]
    public async Task FremderLogin_kannNichtFuerFremdeInstanzSchreiben()
    {
        var setup = await NewServerAsync(_watcher);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlAuditConfigCheckStore(_other, setup.InstanceId).RecordAsync(Result(setup.ShareId), CancellationToken.None));

        Assert.Equal(50003, ex.Number);
        Assert.Equal(0, await CountAsync(setup.ShareId));
    }

    [Fact]
    public async Task FreigabeEinesAnderenServers_wirdAbgewiesen()
    {
        var mine = await NewServerAsync(_watcher);
        var foreign = await NewServerAsync(_other);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlAuditConfigCheckStore(_watcher, mine.InstanceId).RecordAsync(Result(foreign.ShareId), CancellationToken.None));

        Assert.Equal(50003, ex.Number);
        Assert.Equal(0, await CountAsync(foreign.ShareId));
    }

    [Fact]
    public async Task DeaktivierterServer_wirdAbgewiesen()
    {
        var setup = await NewServerAsync(_watcher, enabled: false);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlAuditConfigCheckStore(_watcher, setup.InstanceId).RecordAsync(Result(setup.ShareId), CancellationToken.None));

        Assert.Equal(50003, ex.Number);
    }

    [Fact]
    public async Task UnbekannteFreigabe_wirdAbgewiesen()
    {
        var setup = await NewServerAsync(_watcher);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlAuditConfigCheckStore(_watcher, setup.InstanceId).RecordAsync(Result(int.MaxValue), CancellationToken.None));

        Assert.Equal(50003, ex.Number);
    }

    [Fact]
    public async Task LangerText_wirdBegrenzt()
    {
        var setup = await NewServerAsync(_watcher);

        await new SqlAuditConfigCheckStore(_watcher, setup.InstanceId)
            .RecordAsync(Result(setup.ShareId, detail: new string('x', 5000)), CancellationToken.None);

        Assert.True(((string)(await RowAsync(setup.ShareId))[5]).Length <= 2000);
    }

    [Fact]
    public async Task FehlendePflichtparameter_werdenAbgewiesen()
    {
        var setup = await NewServerAsync(_watcher);
        await using var connection = new SqlConnection(_watcher);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(
            "EXEC dbo.usp_Watcher_RecordAuditConfigCheck @InstanceId = @i, @ShareId = @s, @AuditPolicyOk = NULL, @SaclPresent = 1, @Reachable = 1",
            connection);
        cmd.Parameters.AddWithValue("@i", setup.InstanceId);
        cmd.Parameters.AddWithValue("@s", setup.ShareId);

        var ex = await Assert.ThrowsAsync<SqlException>(() => cmd.ExecuteNonQueryAsync());

        Assert.Equal(50013, ex.Number);
    }

    [Theory]
    [InlineData("INSERT INTO dbo.AuditConfigCheckRecords (MonitoredShareId, CheckedOn, AuditPolicyOk, SaclPresent, Reachable) VALUES (1, SYSUTCDATETIME(), 1, 1, 1)")]
    [InlineData("UPDATE dbo.AuditConfigCheckRecords SET AuditPolicyOk = 1")]
    [InlineData("DELETE FROM dbo.AuditConfigCheckRecords")]
    [InlineData("SELECT TOP 1 Id FROM dbo.AuditConfigCheckRecords")]
    public async Task DirekterZugriffAufTabelle_istVerweigert(string sql)
    {
        await using var connection = new SqlConnection(_watcher);
        await connection.OpenAsync();
        await using var cmd = new SqlCommand(sql, connection);

        var ex = await Assert.ThrowsAsync<SqlException>(() => cmd.ExecuteNonQueryAsync());

        Assert.Equal(PermissionDenied, ex.Number);
    }

    [Theory]
    [InlineData(WatcherLogin.WebappName, "role_webapp")]
    [InlineData(WatcherLogin.NoRoleName, null)]
    public async Task AndereRollen_duerfenDieProzedurNichtAusfuehren(string login, string? role)
    {
        var connection = await WatcherLogin.EnsureAsync(db.ConnectionString, login, role);
        await using var sql = new SqlConnection(connection);
        await sql.OpenAsync();
        await using var cmd = new SqlCommand(
            "DECLARE @g UNIQUEIDENTIFIER = NEWID(); EXEC dbo.usp_Watcher_RecordAuditConfigCheck @InstanceId = @g, @ShareId = 1, @AuditPolicyOk = 1, @SaclPresent = 1, @Reachable = 1",
            sql);

        var ex = await Assert.ThrowsAsync<SqlException>(() => cmd.ExecuteNonQueryAsync());

        Assert.Equal(PermissionDenied, ex.Number);
    }
}
