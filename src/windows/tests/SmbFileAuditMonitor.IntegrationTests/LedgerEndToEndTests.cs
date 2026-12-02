using System.Text.RegularExpressions;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Ledger;

namespace SmbFileAuditMonitor.IntegrationTests;

/// <summary>
/// Gesamtweg der Ledger-Verifikation gegen echtes SQL Server 2022 (Issue #28): Digest auf den WORM-Share (Verzeichnis),
/// Verifikation, Aufzeichnung in <c>LedgerVerificationRecords</c> und Alarm. Manipuliert wird der Vertrauensanker
/// (Digest-Datei), weil das Ledger selbst per Konstruktion keine Änderungen zulässt.
/// </summary>
[Collection(SqlCollection.Name)]
public sealed partial class LedgerEndToEndTests(SqlServerFixture db) : IAsyncLifetime, IDisposable
{
    private readonly string _worm = Directory.CreateTempSubdirectory("sfam-e2e-worm-").FullName;
    private string _webapp = string.Empty;

    private sealed class RecordingSink : ILedgerAlertSink
    {
        public List<LedgerVerificationResult> Tamper { get; } = [];
        public List<LedgerVerificationResult> Verified { get; } = [];

        public Task TamperDetectedAsync(LedgerVerificationResult result, CancellationToken ct)
        {
            Tamper.Add(result);
            return Task.CompletedTask;
        }

        public Task VerifiedAsync(LedgerVerificationResult result, CancellationToken ct)
        {
            Verified.Add(result);
            return Task.CompletedTask;
        }
    }

    public async Task InitializeAsync()
    {
        _webapp = await WatcherLogin.EnsureAsync(db.ConnectionString, WatcherLogin.WebappName, "role_webapp");
        await db.ScalarAsync<int>("DELETE FROM dbo.LedgerVerificationRecords; SELECT 0");
        var unknown = await db.ScalarAsync<long>("SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = N'UNKNOWN'");
        await new SqlAuditEventWriter(db.ConnectionString).WriteBatchAsync(
        [
            new LedgerAuditEvent(Guid.NewGuid().ToString("N"), "FS01", db.ServerId, db.ShareId, @"D:\Shares\Finance\e2e.xlsx", false, null,
                "Create", unknown, new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc), "Matched", 1.0, null, null),
        ], CancellationToken.None);
    }

    public Task DisposeAsync() => Task.CompletedTask;

    public void Dispose() => Directory.Delete(_worm, recursive: true);

    private LedgerDigestPublisher Publisher() =>
        new(new SqlLedgerDigestSource(_webapp), new FileDigestStore(_worm), TimeProvider.System);

    private (LedgerVerificationRunner Runner, RecordingSink Sink) Runner()
    {
        var sink = new RecordingSink();
        return (new LedgerVerificationRunner(new FileDigestStore(_worm), new SqlLedgerVerifier(_webapp),
            new SqlLedgerVerificationStore(_webapp), sink, TimeProvider.System), sink);
    }

    private Task<int> CountAsync(bool succeeded) =>
        db.ScalarAsync<int>("SELECT COUNT(*) FROM dbo.LedgerVerificationRecords WHERE Succeeded = @s", ("@s", succeeded));

    [Fact]
    public async Task Digest_landetAlsDateiAufDemWormShare()
    {
        var path = await Publisher().PublishAsync(CancellationToken.None);

        Assert.Equal(_worm, Path.GetDirectoryName(path));
        using var doc = System.Text.Json.JsonDocument.Parse(await File.ReadAllTextAsync(path));
        Assert.True(doc.RootElement.TryGetProperty("hash", out _));
    }

    [Fact]
    public async Task UnveraenderterDigest_wirdBestaetigt_undAufgezeichnet()
    {
        await Publisher().PublishAsync(CancellationToken.None);
        var (runner, sink) = Runner();
        using var _ = runner;

        var result = await runner.RunAsync(LedgerTriggers.OnDemand, CancellationToken.None);

        Assert.True(result.Succeeded, result.FailureDetail);
        Assert.Single(sink.Verified);
        Assert.Empty(sink.Tamper);
        Assert.Equal(1, await CountAsync(true));
        Assert.Equal(_worm, result.DigestSource);
    }

    [Fact]
    public async Task ManipulierterDigest_wirdErkannt_aufgezeichnet_undAlarmiert()
    {
        var path = await Publisher().PublishAsync(CancellationToken.None);
        var json = await File.ReadAllTextAsync(path);
        await File.WriteAllTextAsync(path, HashStart().Replace(json, "\"hash\":\"0xFF"));
        var (runner, sink) = Runner();
        using var _ = runner;

        var result = await runner.RunAsync(LedgerTriggers.Scheduled, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.False(string.IsNullOrWhiteSpace(result.FailureDetail));
        Assert.Single(sink.Tamper);
        Assert.Empty(sink.Verified);
        Assert.Equal(1, await CountAsync(false));
    }

    [Fact]
    public async Task LeererWormShare_giltAlsFehlenderVertrauensanker_underzeugtAlarm()
    {
        var (runner, sink) = Runner();
        using var _ = runner;

        var result = await runner.RunAsync(LedgerTriggers.Scheduled, CancellationToken.None);

        Assert.False(result.Succeeded);
        Assert.Single(sink.Tamper);
        Assert.Equal(1, await CountAsync(false));
    }

    [GeneratedRegex("\"hash\"\\s*:\\s*\"0x[0-9A-Fa-f]{2}")]
    private static partial Regex HashStart();
}
