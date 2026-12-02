using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Operations;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Dead-Letter erneut einspielen bzw. verwerfen unter <c>role_webapp</c> (Issue #30, Spec 7.7):
/// Replay ist idempotent, jede Aktion steht im <c>AppAuditLog</c>.
/// </summary>
[Collection(SqlCollection.Name)]
public class SqlDeadLetterAdminTests(SqlServerFixture db) : IAsyncLifetime
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, 123, DateTimeKind.Utc);
    private string _webapp = string.Empty;

    public async Task InitializeAsync() =>
        _webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");

    public Task DisposeAsync() => Task.CompletedTask;

    private SqlDeadLetterAdmin Sut() => new(_webapp);

    private PendingAuditEvent Pending(string subjectKey = "UNKNOWN", string? ambiguity = null) => new(
        Guid.NewGuid().ToString("N"), "FS01", db.ServerId, db.ShareId, @"D:\Shares\Finance\Bericht.xlsx", false,
        @"D:\Shares\Finance\Alt.xlsx", "Rename", subjectKey, T0, ambiguity is null ? "Matched" : "Ambiguous", 0.75, ambiguity, "10.0.0.7");

    private async Task<long> DeadLetterAsync(PendingAuditEvent e)
    {
        await new SqlDeadLetterSink(db.ConnectionString).WriteAsync(e, "Testfehler", CancellationToken.None);
        return await db.ScalarAsync<long>(
            "SELECT MAX(Id) FROM dbo.DeadLetterEvents WHERE RawPayloadJson LIKE @p", ("@p", $"%{e.EventKey}%"));
    }

    private Task<int> LedgerCountAsync(string key) =>
        db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", key));

    private Task<string> StatusAsync(long id) =>
        db.ScalarAsync<string>("SELECT Status FROM dbo.DeadLetterEvents WHERE Id = @i", ("@i", id));

    private Task<int> AuditCountAsync(long id, string action) => db.ScalarAsync<int>(
        "SELECT COUNT(*) FROM dbo.AppAuditLog WHERE ResourceType = N'DeadLetter' AND ResourceId = @r AND Action = @a",
        ("@r", id.ToString(System.Globalization.CultureInfo.InvariantCulture)), ("@a", action));

    private async Task<long> SubjectAsync(string key) => await db.ScalarAsync<long>(
        "INSERT INTO dbo.DataSubjects (SubjectKey, FirstSeen, LastSeen) OUTPUT inserted.Id VALUES (@k, SYSUTCDATETIME(), SYSUTCDATETIME())",
        ("@k", key));

    [Fact]
    public async Task Replay_schreibtEreignisInsLedger_undUebernimmtAlleFelder()
    {
        var e = Pending();
        var id = await DeadLetterAsync(e);

        Assert.Equal(DeadLetterOutcome.Replayed, await Sut().ReplayAsync(id, @"LAB\anna", "10.1.1.1", CancellationToken.None));

        const string where = " FROM dbo.FileAuditEvents WHERE EventKey = @k";
        var k = ("@k", (object?)e.EventKey);
        Assert.Equal(e.FilePath, await db.ScalarAsync<string>("SELECT FilePath" + where, k));
        Assert.Equal(e.OldFilePath, await db.ScalarAsync<string>("SELECT OldFilePath" + where, k));
        Assert.Equal(e.Action, await db.ScalarAsync<string>("SELECT Action" + where, k));
        Assert.Equal(T0, await db.ScalarAsync<DateTime>("SELECT Timestamp" + where, k));
        Assert.Equal(e.AttributionState, await db.ScalarAsync<string>("SELECT AttributionState" + where, k));
        Assert.Equal(e.CorrelationConfidence, await db.ScalarAsync<double>("SELECT CorrelationConfidence" + where, k));
        Assert.Equal(e.ClientIpAddress, await db.ScalarAsync<string>("SELECT ClientIpAddress" + where, k));
        Assert.Equal(e.MachineName, await db.ScalarAsync<string>("SELECT MachineName" + where, k));
        Assert.Equal(await db.ScalarAsync<long>("SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = N'UNKNOWN'"),
            await db.ScalarAsync<long>("SELECT SubjectId" + where, k));
        Assert.Equal("Replayed", await StatusAsync(id));
        Assert.Equal(1, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.DeadLetterEvents WHERE Id = @i AND ResolvedOn IS NOT NULL", ("@i", id)));
        Assert.Equal(1, await AuditCountAsync(id, "DeadLetterReplayed"));
        Assert.Equal(@"LAB\anna", await db.ScalarAsync<string>(
            "SELECT TOP 1 ActorName FROM dbo.AppAuditLog WHERE ResourceType = N'DeadLetter' AND ResourceId = @r ORDER BY Id DESC",
            ("@r", id.ToString(System.Globalization.CultureInfo.InvariantCulture))));
    }

    [Fact]
    public async Task Replay_zweimal_istIdempotent_keinDuplikat()
    {
        var e = Pending();
        var id = await DeadLetterAsync(e);

        Assert.Equal(DeadLetterOutcome.Replayed, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));
        Assert.Equal(DeadLetterOutcome.AlreadyReplayed, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));

        Assert.Equal(1, await LedgerCountAsync(e.EventKey));
        Assert.Equal("Replayed", await StatusAsync(id));
    }

    [Fact]
    public async Task Replay_parallel_schreibtGenauEinmal()
    {
        var e = Pending();
        var id = await DeadLetterAsync(e);

        var outcomes = await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => Sut().ReplayAsync(id, "anna", null, CancellationToken.None)));

        Assert.Equal(1, outcomes.Count(o => o == DeadLetterOutcome.Replayed));
        Assert.All(outcomes, o => Assert.Contains(o, new[] { DeadLetterOutcome.Replayed, DeadLetterOutcome.AlreadyReplayed }));
        Assert.Equal(1, await LedgerCountAsync(e.EventKey));
    }

    [Fact]
    public async Task Replay_EreignisBereitsImLedger_keinDuplikat_wirdAlsErledigtMarkiert()
    {
        var e = Pending();
        var unknown = await db.ScalarAsync<long>("SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = N'UNKNOWN'");
        await new SqlAuditEventWriter(db.ConnectionString).WriteBatchAsync(
            [new LedgerAuditEvent(e.EventKey, e.MachineName, e.MonitoredServerId, e.MonitoredShareId, e.FilePath, e.PathTruncated,
                e.OldFilePath, e.Action, unknown, e.Timestamp, e.AttributionState, e.CorrelationConfidence, null, e.ClientIpAddress)],
            CancellationToken.None);
        var id = await DeadLetterAsync(e);

        Assert.Equal(DeadLetterOutcome.AlreadyInLedger, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));

        Assert.Equal(1, await LedgerCountAsync(e.EventKey));
        Assert.Equal("Replayed", await StatusAsync(id));
    }

    [Fact]
    public async Task Replay_loestMehrdeutigkeitsKandidatenInSubjectIdsAuf()
    {
        var a = "K-" + Guid.NewGuid().ToString("N");
        var b = "K-" + Guid.NewGuid().ToString("N");
        var idA = await SubjectAsync(a);
        var idB = await SubjectAsync(b);
        var e = Pending(subjectKey: a, ambiguity: $"[\"{a}\",\"{b}\"]");
        var id = await DeadLetterAsync(e);

        Assert.Equal(DeadLetterOutcome.Replayed, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));

        Assert.Equal(idA, await db.ScalarAsync<long>("SELECT SubjectId FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", e.EventKey)));
        Assert.Equal($"[{idA},{idB}]", await db.ScalarAsync<string>(
            "SELECT CorrelationAmbiguity FROM dbo.FileAuditEvents WHERE EventKey = @k", ("@k", e.EventKey)));
    }

    [Fact]
    public async Task Replay_unaufloesbarerSchluessel_bleibtOffen_zaehltVersuch()
    {
        var e = Pending(subjectKey: "K-fehlt-" + Guid.NewGuid().ToString("N"));
        var id = await DeadLetterAsync(e);

        Assert.Equal(DeadLetterOutcome.Unresolved, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));

        Assert.Equal(0, await LedgerCountAsync(e.EventKey));
        Assert.Equal("Pending", await StatusAsync(id));
        Assert.Equal(2, await db.ScalarAsync<int>("SELECT AttemptCount FROM dbo.DeadLetterEvents WHERE Id = @i", ("@i", id)));
        Assert.Equal(1, await AuditCountAsync(id, "DeadLetterReplayed"));
    }

    [Fact]
    public async Task Verwerfen_mitGrund_wirdAuditiert_undReplayDanachAbgewiesen()
    {
        var e = Pending();
        var id = await DeadLetterAsync(e);

        Assert.Equal(DeadLetterOutcome.Discarded,
            await Sut().DiscardAsync(id, "anna", "Testdatensatz ohne Bedeutung", null, CancellationToken.None));
        Assert.Equal(DeadLetterOutcome.AlreadyDiscarded,
            await Sut().DiscardAsync(id, "anna", "nochmal", null, CancellationToken.None));
        Assert.Equal(DeadLetterOutcome.AlreadyDiscarded, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));

        Assert.Equal("Discarded", await StatusAsync(id));
        Assert.Equal(0, await LedgerCountAsync(e.EventKey));
        Assert.Contains("Testdatensatz ohne Bedeutung", await db.ScalarAsync<string>(
            "SELECT TOP 1 Detail FROM dbo.AppAuditLog WHERE ResourceType = N'DeadLetter' AND ResourceId = @r AND Action = N'DeadLetterDiscarded' ORDER BY Id",
            ("@r", id.ToString(System.Globalization.CultureInfo.InvariantCulture))), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Verwerfen_nachReplay_wirdAbgewiesen()
    {
        var id = await DeadLetterAsync(Pending());
        await Sut().ReplayAsync(id, "anna", null, CancellationToken.None);

        Assert.Equal(DeadLetterOutcome.AlreadyReplayed, await Sut().DiscardAsync(id, "anna", "zu spät", null, CancellationToken.None));
        Assert.Equal("Replayed", await StatusAsync(id));
    }

    [Fact]
    public async Task UnbekannteId_liefertNotFound()
    {
        Assert.Equal(DeadLetterOutcome.NotFound, await Sut().ReplayAsync(long.MaxValue, "anna", null, CancellationToken.None));
        Assert.Equal(DeadLetterOutcome.NotFound, await Sut().DiscardAsync(long.MaxValue, "anna", "x", null, CancellationToken.None));
    }

    [Fact]
    public async Task WatcherLogin_darfNichtEinspielen()
    {
        var watcher = await WatcherLogin.EnsureAsync(db.ConnectionString);
        var id = await DeadLetterAsync(Pending());

        await Assert.ThrowsAsync<Microsoft.Data.SqlClient.SqlException>(
            () => new SqlDeadLetterAdmin(watcher).ReplayAsync(id, "watcher", null, CancellationToken.None));
        Assert.Equal("Pending", await StatusAsync(id));
    }

    // --- Bindungsprüfungen wie usp_Watcher_InsertAuditEvents (Sicherheitsbefund zu #30) ---

    private async Task<(int Server, int Share)> BoundServerAsync(string machine)
    {
        var server = await db.ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, RegisteredOn, DbPrincipal) OUTPUT inserted.Id VALUES (@m, NEWID(), @m, SYSUTCDATETIME(), ORIGINAL_LOGIN())",
            ("@m", machine));
        var share = await db.ScalarAsync<int>(
            "INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, DisplayName, CreatedOn) OUTPUT inserted.Id VALUES (@s, @u, @m, SYSUTCDATETIME())",
            ("@s", server), ("@u", $@"\\{machine}\Daten"), ("@m", machine));
        return (server, share);
    }

    private static string Machine() => "DL" + Guid.NewGuid().ToString("N")[..10];

    [Fact]
    public async Task Replay_deaktivierterServer_wirdAbgewiesen()
    {
        var machine = Machine();
        var (server, share) = await BoundServerAsync(machine);
        var e = Pending() with { MachineName = machine, MonitoredServerId = server, MonitoredShareId = share };
        var id = await DeadLetterAsync(e);
        await db.ScalarAsync<int>("UPDATE dbo.MonitoredServers SET IsEnabled = 0 WHERE Id = @s; SELECT 0", ("@s", server));

        Assert.Equal(DeadLetterOutcome.Invalid, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));
        Assert.Equal(0, await LedgerCountAsync(e.EventKey));
        Assert.Equal("Pending", await StatusAsync(id));
    }

    [Fact]
    public async Task Replay_MaschinennamePasstNichtZumServer_wirdAbgewiesen()
    {
        var e = Pending() with { MachineName = "FREMD01" };
        var id = await DeadLetterAsync(e);

        Assert.Equal(DeadLetterOutcome.Invalid, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));
        Assert.Equal(0, await LedgerCountAsync(e.EventKey));
    }

    [Fact]
    public async Task Replay_FreigabeEinesAnderenServers_wirdAbgewiesen()
    {
        var (_, foreignShare) = await BoundServerAsync(Machine());
        var e = Pending() with { MonitoredShareId = foreignShare };
        var id = await DeadLetterAsync(e);

        Assert.Equal(DeadLetterOutcome.Invalid, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));
        Assert.Equal(0, await LedgerCountAsync(e.EventKey));
    }

    [Fact]
    public async Task Replay_SchreiberNichtAnServerGebunden_wirdAbgewiesen()
    {
        var e = Pending();
        var payload = System.Text.Json.JsonSerializer.Serialize(e);
        var id = await db.ScalarAsync<long>(
            "INSERT INTO dbo.DeadLetterEvents (CapturedOn, MonitoredServerId, RawPayloadJson, FailureReason, WriterPrincipal) OUTPUT inserted.Id VALUES (SYSUTCDATETIME(), @s, @p, N'x', N'fremder_login')",
            ("@s", db.ServerId), ("@p", payload));

        Assert.Equal(DeadLetterOutcome.Invalid, await Sut().ReplayAsync(id, "anna", null, CancellationToken.None));
        Assert.Equal(0, await LedgerCountAsync(e.EventKey));
    }

    [Fact]
    public async Task DeadLetter_vermerktSchreibendenLogin()
    {
        var id = await DeadLetterAsync(Pending());

        Assert.Equal(await db.ScalarAsync<string>("SELECT ORIGINAL_LOGIN()"),
            await db.ScalarAsync<string>("SELECT WriterPrincipal FROM dbo.DeadLetterEvents WHERE Id = @i", ("@i", id)));
    }

    [Fact]
    public async Task DeadLetter_WatcherOhneBindungAnDenServer_wirdAbgewiesen()
    {
        var watcher = await WatcherLogin.EnsureAsync(db.ConnectionString);
        var e = Pending(); // Testserver gehört dem Admin-Login, nicht dem Watcher

        await Assert.ThrowsAsync<Microsoft.Data.SqlClient.SqlException>(
            () => new SqlDeadLetterSink(watcher).WriteAsync(e, "x", CancellationToken.None));
        Assert.Equal(0, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.DeadLetterEvents WHERE RawPayloadJson LIKE @p", ("@p", $"%{e.EventKey}%")));
    }

    [Fact]
    public async Task DeadLetter_WatcherHatKeinDirektesInsert()
    {
        var watcher = await WatcherLogin.EnsureAsync(db.ConnectionString);
        await using var connection = new Microsoft.Data.SqlClient.SqlConnection(watcher);
        await connection.OpenAsync();
        await using var cmd = new Microsoft.Data.SqlClient.SqlCommand(
            $"INSERT INTO dbo.DeadLetterEvents (CapturedOn, MonitoredServerId, RawPayloadJson, FailureReason) VALUES (SYSUTCDATETIME(), {db.ServerId}, N'{{}}', N'x')",
            connection);

        await Assert.ThrowsAsync<Microsoft.Data.SqlClient.SqlException>(() => cmd.ExecuteNonQueryAsync());
    }
}
