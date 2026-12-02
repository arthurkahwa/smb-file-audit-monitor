using Microsoft.Data.SqlClient;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Scrubbing;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Event-Log-Scrubber gegen die echte DB (#25), bewusst mit Logins in <c>role_watcher</c>: ein Watcher bestätigt nur
/// EventKeys seines EIGENEN, an seinen Login gebundenen Servers und protokolliert Läufe nur für diesen Server.
/// Eigene Logins je Test, damit andere Tests keine zusätzlichen Serverzeilen an die Logins binden.
/// </summary>
[Collection(SqlCollection.Name)]
public class ScrubProcsTests(SqlServerFixture db) : IAsyncLifetime
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);

    private string _a = string.Empty;
    private string _b = string.Empty;
    private int _serverA;
    private int _serverB;

    public async Task InitializeAsync()
    {
        var suffix = Guid.NewGuid().ToString("N")[..8];
        _a = await WatcherLogin.EnsureAsync(db.ConnectionString, $"sfam_scrub_a_{suffix}");
        _b = await WatcherLogin.EnsureAsync(db.ConnectionString, $"sfam_scrub_b_{suffix}");
        _serverA = await NewServerAsync($"sfam_scrub_a_{suffix}", enabled: true);
        _serverB = await NewServerAsync($"sfam_scrub_b_{suffix}", enabled: true);
    }

    public Task DisposeAsync() => Task.CompletedTask;

    private Task<int> NewServerAsync(string principal, bool enabled) => db.ScalarAsync<int>(
        """
        INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, IsEnabled, RegisteredOn, DbPrincipal)
        OUTPUT inserted.Id VALUES (CONVERT(NVARCHAR(36), NEWID()), NEWID(), N'x', @e, SYSUTCDATETIME(), @p)
        """, ("@e", enabled), ("@p", principal));

    private async Task<string> WriteEventAsync(string connection, int serverId)
    {
        var machine = await db.ScalarAsync<string>("SELECT MachineName FROM dbo.MonitoredServers WHERE Id = @s", ("@s", serverId));
        var shareId = await db.ScalarAsync<int>($"""
            INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, CreatedOn)
            OUTPUT inserted.Id VALUES ({serverId}, N'\\X\S{Guid.NewGuid():N}', N'D:\\Scrub', N'Scrub', SYSUTCDATETIME())
            """);
        var e = new LedgerAuditEvent(Guid.NewGuid().ToString("N"), machine, serverId, shareId, @"D:\Shares\a.xlsx", false, null,
            "Create", await db.ScalarAsync<long>("SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = N'UNKNOWN'"),
            T0, "Unattributed", 0, null, null);
        await new SqlAuditEventWriter(connection).WriteBatchAsync([e], CancellationToken.None);
        return e.EventKey;
    }

    private static async Task<int> ExecAsync(string connection, string sql, params (string Name, object Value)[] parameters)
    {
        await using var c = new SqlConnection(connection);
        await c.OpenAsync();
        await using var cmd = new SqlCommand(sql, c);
        foreach (var (n, v) in parameters)
            cmd.Parameters.AddWithValue(n, v);
        return await cmd.ExecuteNonQueryAsync();
    }

    // ------------------------------------------------------------------ ConfirmEventKeys

    [Fact]
    public async Task Confirm_EigenerSchluessel_Bestaetigt_FremdeUndUnbekannteNie()
    {
        var own = await WriteEventAsync(_a, _serverA);
        var foreign = await WriteEventAsync(_b, _serverB);
        var unknown = Guid.NewGuid().ToString("N");

        var confirmed = await new SqlLedgerConfirmer(_a).ConfirmAsync([own, foreign, unknown], CancellationToken.None);

        Assert.Equal([own], confirmed.ToArray());
    }

    [Fact]
    public async Task Confirm_UmgekehrteSicht_BestaetigtNurDenEigenen()
    {
        var own = await WriteEventAsync(_a, _serverA);
        var foreign = await WriteEventAsync(_b, _serverB);

        var confirmed = await new SqlLedgerConfirmer(_b).ConfirmAsync([own, foreign], CancellationToken.None);

        Assert.Equal([foreign], confirmed.ToArray());
    }

    [Fact]
    public async Task Confirm_DeaktivierterServer_BestaetigtNichts()
    {
        var own = await WriteEventAsync(_a, _serverA);
        await db.ScalarAsync<int>("UPDATE dbo.MonitoredServers SET IsEnabled = 0 WHERE Id = @s; SELECT 0", ("@s", _serverA));

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlLedgerConfirmer(_a).ConfirmAsync([own], CancellationToken.None));

        Assert.Equal(50002, ex.Number);
    }

    [Fact]
    public async Task Confirm_LoginOhneServer_Fehler50002()
    {
        var other = await WatcherLogin.EnsureAsync(db.ConnectionString, $"sfam_scrub_c_{Guid.NewGuid():N}"[..28]);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlLedgerConfirmer(other).ConfirmAsync(["x"], CancellationToken.None));

        Assert.Equal(50002, ex.Number);
    }

    [Fact]
    public async Task Confirm_ZuVieleSchluessel_Fehler50013_ClientSeitigVorherAbgewiesen()
    {
        var keys = Enumerable.Range(0, 1001).Select(i => $"k{i}").ToList();

        await Assert.ThrowsAsync<ArgumentException>(() => new SqlLedgerConfirmer(_a).ConfirmAsync(keys, CancellationToken.None));
        var ex = await Assert.ThrowsAsync<SqlException>(() => ExecAsync(_a, """
            DECLARE @k dbo.EventKeyBatch;
            INSERT INTO @k SELECT TOP (1001) CONVERT(NVARCHAR(10), ROW_NUMBER() OVER (ORDER BY (SELECT 1))) FROM sys.all_objects a CROSS JOIN sys.all_objects b;
            EXEC dbo.usp_Watcher_ConfirmEventKeys @k
            """));
        Assert.Equal(50013, ex.Number);
    }

    [Fact]
    public async Task Confirm_LeereMenge_LiefertLeer_OhneDatenbankzugriff() =>
        Assert.Empty(await new SqlLedgerConfirmer("Server=ungueltig").ConfirmAsync([], CancellationToken.None));

    [Fact]
    public async Task Confirm_NurWatcherRolle()
    {
        var webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");

        var ex = await Assert.ThrowsAsync<SqlException>(() => new SqlLedgerConfirmer(webapp).ConfirmAsync(["x"], CancellationToken.None));

        Assert.Equal(229, ex.Number);
    }

    // ------------------------------------------------------------------ RecordScrub

    [Fact]
    public async Task RecordScrub_SchreibtFuerEigenenServer_ServerUndZeitpunktVonDatenbank()
    {
        var id = await new SqlScrubRecorder(_a).InsertAsync(new ScrubRunRecord(10, 4, ScrubTrigger.OnDemand, 1234), CancellationToken.None);

        Assert.Equal(_serverA, await db.ScalarAsync<int>("SELECT MonitoredServerId FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
        Assert.Equal("OnDemand", await db.ScalarAsync<string>("SELECT TriggerType FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
        Assert.Equal(10, await db.ScalarAsync<int>("SELECT EventsProcessed FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
        Assert.Equal(4, await db.ScalarAsync<int>("SELECT EventsScrubbed FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
        Assert.Equal(1234, await db.ScalarAsync<int>("SELECT DurationMs FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
        Assert.True(Math.Abs((DateTime.UtcNow - await db.ScalarAsync<DateTime>(
            "SELECT ScrubTimestamp FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id))).TotalMinutes) < 5);
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.EventLogScrubRecords WHERE MonitoredServerId = @s", ("@s", _serverB)));
    }

    [Theory]
    [InlineData(-1, 0, "Scheduled", 0)]
    [InlineData(1, -1, "Scheduled", 0)]
    [InlineData(1, 2, "Scheduled", 0)]
    [InlineData(1, 1, "Scheduled", -5)]
    [InlineData(1, 1, "Manual", 0)]
    [InlineData(1, 1, "scheduled; DROP TABLE x", 0)]
    public async Task RecordScrub_UngueltigeWerte_Fehler50014(int processed, int scrubbed, string trigger, int duration)
    {
        var ex = await Assert.ThrowsAsync<SqlException>(() => ExecAsync(_a,
            "EXEC dbo.usp_Watcher_RecordScrub @p, @s, @t, @d",
            ("@p", processed), ("@s", scrubbed), ("@t", trigger), ("@d", duration)));

        Assert.Equal(50014, ex.Number);
        Assert.Equal(0, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.EventLogScrubRecords WHERE MonitoredServerId = @s", ("@s", _serverA)));
    }

    [Fact]
    public async Task RecordScrub_DataAtRisk_SpeichertRecordIdBereich()
    {
        var id = await new SqlScrubRecorder(_a).InsertAsync(
            new ScrubRunRecord(5, 0, ScrubTrigger.Scheduled, 10, ScrubRunOutcome.DataAtRisk, 41, 77), CancellationToken.None);

        Assert.Equal("DataAtRisk", await db.ScalarAsync<string>("SELECT Outcome FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
        Assert.Equal(41L, await db.ScalarAsync<long>("SELECT RiskFromRecordId FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
        Assert.Equal(77L, await db.ScalarAsync<long>("SELECT RiskToRecordId FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
    }

    [Fact]
    public async Task RecordScrub_Standard_IstCompletedOhneBereich()
    {
        var id = await new SqlScrubRecorder(_a).InsertAsync(new ScrubRunRecord(1, 0, ScrubTrigger.Scheduled, 1), CancellationToken.None);

        Assert.Equal("Completed", await db.ScalarAsync<string>("SELECT Outcome FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
        Assert.Equal(DBNull.Value, await db.ScalarAsync<object>("SELECT RiskFromRecordId FROM dbo.EventLogScrubRecords WHERE Id = @i", ("@i", id)));
    }

    [Theory]
    [InlineData("Unbekannt", null, null)]
    [InlineData("DataAtRisk", null, null)]
    [InlineData("DataAtRisk", 9L, 3L)]
    [InlineData("Completed", 1L, null)]
    [InlineData("Failed", null, 2L)]
    public async Task RecordScrub_UngueltigeOutcomeOderBereiche_Fehler50014(string outcome, long? from, long? to)
    {
        var ex = await Assert.ThrowsAsync<SqlException>(() => ExecAsync(_a,
            "EXEC dbo.usp_Watcher_RecordScrub 1, 0, N'Scheduled', 1, @o, @f, @t",
            ("@o", outcome), ("@f", (object?)from ?? DBNull.Value), ("@t", (object?)to ?? DBNull.Value)));

        Assert.Equal(50014, ex.Number);
    }

    [Fact]
    public async Task RecordScrub_ZweiAktivierteServerDesLogins_Fehler50002()
    {
        var principal = await db.ScalarAsync<string>("SELECT DbPrincipal FROM dbo.MonitoredServers WHERE Id = @s", ("@s", _serverA));
        await NewServerAsync(principal, enabled: true);

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlScrubRecorder(_a).RecordAsync(new ScrubRunRecord(1, 0, ScrubTrigger.Scheduled, 1), CancellationToken.None));

        Assert.Equal(50002, ex.Number);
    }

    [Fact]
    public async Task RecordScrub_DeaktivierterServer_Fehler50002()
    {
        await db.ScalarAsync<int>("UPDATE dbo.MonitoredServers SET IsEnabled = 0 WHERE Id = @s; SELECT 0", ("@s", _serverB));

        var ex = await Assert.ThrowsAsync<SqlException>(() =>
            new SqlScrubRecorder(_b).RecordAsync(new ScrubRunRecord(1, 0, ScrubTrigger.Scheduled, 1), CancellationToken.None));

        Assert.Equal(50002, ex.Number);
    }

    [Fact]
    public async Task RecordScrub_DirektesInsertAlsWatcher_Verweigert()
    {
        var ex = await Assert.ThrowsAsync<SqlException>(() => ExecAsync(_a, $"""
            INSERT INTO dbo.EventLogScrubRecords (MonitoredServerId, ScrubTimestamp, EventsProcessed, EventsScrubbed, TriggerType, DurationMs)
            VALUES ({_serverB}, SYSUTCDATETIME(), 0, 0, N'Scheduled', 0)
            """));

        Assert.Equal(229, ex.Number);
    }
}
