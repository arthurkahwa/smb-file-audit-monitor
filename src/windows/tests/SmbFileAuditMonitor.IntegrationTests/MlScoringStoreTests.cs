using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.ML;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Ml;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// ML-Bewertung gegen das echte Schema unter dem Konto der Web-App (role_webapp, Issue #70): Lesen des Ledgers,
/// idempotentes Einfügen in FileAuditEventScores, Modellmetadaten und die Dashboard-Abfragen.
/// </summary>
[Collection(SqlCollection.Name)]
public sealed class MlScoringStoreTests(SqlServerFixture db) : IAsyncLifetime, IDisposable
{
    private readonly string _models = Path.Combine(Path.GetTempPath(), "sfam-mlit-" + Guid.NewGuid().ToString("N"));
    private string _webapp = string.Empty;
    private DateTime _base;
    private long _subject;

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class Monitor(MlSettings value) : IOptionsMonitor<MlSettings>
    {
        public MlSettings CurrentValue => value;

        public MlSettings Get(string? name) => value;

        public IDisposable? OnChange(Action<MlSettings, string?> listener) => null;
    }

    public async Task InitializeAsync()
    {
        _webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");
        // Eigener Zeitraum je Testinstanz, damit sich die Tests der gemeinsamen Datenbank nicht stören
        // (Ereigniszeit darf laut CK_FileAuditEvents_TimestampLogic nicht in der Zukunft liegen)
        var today = DateTime.UtcNow.Date;
        _base = DateTime.SpecifyKind(today, DateTimeKind.Utc).AddDays(-Random.Shared.Next(20, 300)).AddHours(8);
        var tag = Guid.NewGuid().ToString("N")[..8];
        _subject = await db.ScalarAsync<long>(
            "INSERT INTO dbo.DataSubjects (SubjectKey, UserName, DisplayName, Sid, FirstSeen, LastSeen) OUTPUT inserted.Id VALUES (@k, N'LAB\\ml', N'ML', N'S-1-5-ML', SYSUTCDATETIME(), SYSUTCDATETIME())",
            ("@k", "ML" + tag));
    }

    public Task DisposeAsync() => Task.CompletedTask;

    public void Dispose()
    {
        if (Directory.Exists(_models))
            Directory.Delete(_models, recursive: true);
    }

    private async Task<List<long>> InsertEventsAsync(int count, string action, TimeSpan offset, TimeSpan step)
    {
        var ids = new List<long>();
        for (var i = 0; i < count; i++)
        {
            ids.Add(await db.ScalarAsync<long>("""
                INSERT INTO dbo.FileAuditEvents
                    (FilePath, Action, SubjectId, Timestamp, MachineName, MonitoredShareId, MonitoredServerId, AttributionState, CorrelationConfidence, EventKey)
                OUTPUT inserted.Id
                VALUES (@p, @a, @s, @ts, N'FS01', @sh, @sv, N'Matched', 1.0, @k)
                """,
                ("@p", $@"\\FS01\Finance\ml\d{i}.xlsx"), ("@a", action), ("@s", _subject), ("@ts", _base + offset + step * i),
                ("@sh", db.ShareId), ("@sv", db.ServerId), ("@k", Guid.NewGuid().ToString("N"))));
        }

        return ids;
    }

    [Fact]
    public async Task Web_App_Konto_liest_Ledger_und_schreibt_Bewertungen_idempotent()
    {
        var ids = await InsertEventsAsync(5, "Update", TimeSpan.Zero, TimeSpan.FromMinutes(1));
        var store = new SqlMlScoringStore(_webapp);

        var unscored = (await store.GetUnscoredAsync(_base, DateTime.UtcNow.AddMinutes(1), 100, CancellationToken.None))
            .Where(a => a.SubjectId == _subject).ToList();
        var context = await store.GetSubjectContextAsync([_subject], _base.AddMinutes(-10), _base.AddHours(1), CancellationToken.None);

        Assert.Equal(ids, unscored.Select(a => a.EventId));
        Assert.All(unscored, a => Assert.Equal(DateTimeKind.Utc, a.Timestamp.Kind));
        Assert.Equal(ids.Order(), context.Select(a => a.EventId).Order());

        var scores = new ActivityScorer(new MlSettings(), null).Score([.. context], unscored);
        Assert.Equal(5, await store.InsertScoresAsync(scores, DateTime.UtcNow, CancellationToken.None));
        Assert.Equal(0, await store.InsertScoresAsync(scores, DateTime.UtcNow, CancellationToken.None));
        Assert.Equal(5, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.FileAuditEventScores s JOIN dbo.FileAuditEvents e ON e.Id = s.FileAuditEventId WHERE e.SubjectId = @s AND s.ModelVersion = N'rules-v1'",
            ("@s", _subject)));
        Assert.DoesNotContain(await store.GetUnscoredAsync(_base, DateTime.UtcNow.AddMinutes(1), 100, CancellationToken.None), a => a.SubjectId == _subject);
    }

    [Fact]
    public async Task Trainingshistorie_nimmt_ausgenommene_Pfadsegmente_vor_der_Obergrenze_aus()
    {
        var normal = await InsertEventsAsync(3, "Update", TimeSpan.Zero, TimeSpan.FromMinutes(1));
        var generator = new List<long>();
        foreach (var path in new[] { @"C:\Shares\x\_lasttest\run\a.txt", @"C:\Shares\x\_LASTTEST", @"C:\Shares\x\_lasttest2\a.txt", @"C:\Shares\x\xlasttest\a.txt" })
        {
            generator.Add(await db.ScalarAsync<long>("""
                INSERT INTO dbo.FileAuditEvents
                    (FilePath, Action, SubjectId, Timestamp, MachineName, MonitoredShareId, MonitoredServerId, AttributionState, CorrelationConfidence, EventKey)
                OUTPUT inserted.Id
                VALUES (@p, N'Update', @s, @ts, N'FS01', @sh, @sv, N'Matched', 1.0, @k)
                """,
                ("@p", path), ("@s", _subject), ("@ts", _base.AddHours(2)), ("@sh", db.ShareId), ("@sv", db.ServerId), ("@k", Guid.NewGuid().ToString("N"))));
        }

        var store = new SqlMlScoringStore(_webapp);
        var history = (await store.GetTrainingHistoryAsync(_base.AddMinutes(-1), 1000, ["_lasttest"], CancellationToken.None))
            .Where(a => a.SubjectId == _subject).Select(a => a.EventId).ToList();

        // _lasttest (Mitte und Ende, ohne Beachtung der Schreibweise) fällt weg; _lasttest2 und xlasttest bleiben (LIKE-Platzhalter "_" maskiert)
        Assert.Equal(normal.Concat(generator.Skip(2)).Order(), history.Order());
    }

    [Fact]
    public async Task Modellmetadaten_haben_genau_ein_aktives_Modell()
    {
        var store = new SqlMlScoringStore(_webapp);
        var name = "IntegrationTest-" + Guid.NewGuid().ToString("N")[..6];

        await store.RecordModelAsync(name, _base, 12000, 0.995, @"C:\ml\v1\model.zip", new string('1', 64), new string('2', 64), CancellationToken.None);
        await store.RecordModelAsync(name, _base.AddDays(7), 13000, 0.993, @"C:\ml\v2\model.zip", new string('a', 64), new string('b', 64), CancellationToken.None);
        var active = await store.GetActiveModelAsync(name, CancellationToken.None);

        Assert.NotNull(active);
        Assert.Equal(@"C:\ml\v2\model.zip", active.ModelFilePath);
        Assert.Equal(13000, active.TrainingEventCount);
        Assert.Equal((new string('a', 64), new string('b', 64)), (active.ModelSha256, active.MetaSha256));
        Assert.Equal(1, await db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.MlModelMetadata WHERE ModelName = @n AND IsActive = 1", ("@n", name)));
    }

    [Fact]
    public async Task Bewertungsdienst_bewertet_Massenloeschung_und_Dashboard_zeigt_sie()
    {
        await InsertEventsAsync(10, "Update", TimeSpan.FromHours(1), TimeSpan.FromMinutes(3));
        await InsertEventsAsync(80, "Delete", TimeSpan.FromHours(3), TimeSpan.FromSeconds(3));
        var now = new DateTimeOffset(_base.AddHours(4));
        // Bewertungsdienst mit echter Uhr (IngestTime ist die Serverzeit); Nachbewertungsfenster deckt den Testzeitraum ab
        var settings = new MlSettings { ModelDirectory = _models, MinTrainingEvents = 1_000_000, BackfillDays = 400 };
        var state = new MlRuntimeState();
        var coordinator = new MlScoringCoordinator(new SqlMlScoringStore(_webapp), new Monitor(settings), new MlModelLocation(_models, _models),
            new SmbFileAuditMonitor.WebApp.Ml.PosixModelDirectoryGuard(), state, new FixedTime(DateTimeOffset.UtcNow.AddSeconds(10)), NullLogger<MlScoringCoordinator>.Instance);

        await coordinator.InitializeAsync(CancellationToken.None);
        await coordinator.RunCycleAsync(CancellationToken.None);

        Assert.Equal("Baseline", state.Snapshot().ScoringMode);
        Assert.Equal(30, await db.ScalarAsync<int>(
            "SELECT COUNT(*) FROM dbo.FileAuditEventScores s JOIN dbo.FileAuditEvents e ON e.Id = s.FileAuditEventId WHERE e.SubjectId = @s AND s.IsSuspicious = 1 AND s.RiskLevel IN (N'High', N'Critical') AND e.Action = N'Delete' AND e.Timestamp >= @from",
            ("@s", _subject), ("@from", _base.AddHours(3).AddSeconds(3 * 50))));

        await using var ctx = new FileAuditReadDbContext(new DbContextOptionsBuilder<FileAuditReadDbContext>().UseSqlServer(_webapp).Options);
        var query = new EfMlDashboardQuery(ctx, new FixedTime(now));
        var trends = await query.GetTrendsAsync(6, CancellationToken.None);
        var timeline = await query.GetAnomalyTimelineAsync(6, CancellationToken.None);
        var risky = await query.GetTopRiskyAsync(5, CancellationToken.None);
        var users = await query.GetTopUsersAsync(100, CancellationToken.None);

        var burstHour = new DateTimeOffset(_base.AddHours(3));
        var trend = Assert.Single(trends, t => t.Hour == burstHour);
        Assert.Equal(80, trend.Total);
        Assert.True(trend.Suspicious >= 30);
        Assert.Contains(trends, t => t.Hour == new DateTimeOffset(_base.AddHours(1)) && t.Suspicious == 0);
        Assert.True(Assert.Single(timeline, t => t.Hour == burstHour).MaxScore >= 0.9);
        Assert.All(risky, r => Assert.True(r.Score >= 0.9));
        Assert.Contains(users, u => u.SubjectId == _subject && u.Count >= 30);
        _ = await query.GetSummaryAsync(CancellationToken.None);
    }
}
