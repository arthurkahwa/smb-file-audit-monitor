using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.Shared.Tests.Spool;

/// <summary>
/// Tests für den durablen On-Disk-Spool (Spec 3b.8): at-least-once, Wiederanlauf, Kappung ohne Verwerfen.
/// </summary>
public sealed class SqliteDurableSpoolTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Directory.CreateTempSubdirectory("sfam-spool-").FullName;
    private string DbPath => Path.Combine(_dir, "spool.db");

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private SqliteDurableSpool Open(long maxBytes = 10_000_000, int highWaterPct = 80) =>
        new(new SpoolOptions { Path = DbPath, MaxSizeBytes = maxBytes, HighWaterMarkPct = highWaterPct });

    private static PendingAuditEvent Event(int n) => new(
        EventKey: $"key-{n:D4}",
        MachineName: "FS01",
        MonitoredServerId: 3,
        MonitoredShareId: 7,
        FilePath: $@"D:\Shares\Finance\file{n}.txt",
        PathTruncated: false,
        OldFilePath: null,
        Action: "Update",
        SubjectKey: "subj-42",
        Timestamp: T0.AddSeconds(n),
        AttributionState: "Matched",
        CorrelationConfidence: 1.0,
        CorrelationAmbiguity: null,
        ClientIpAddress: null);

    [Fact]
    public async Task Enqueue_Dequeue_Commit_Rundlauf()
    {
        using var spool = Open();
        await spool.EnqueueAsync(Event(1), CancellationToken.None);
        Assert.Equal(1, spool.Depth);

        var batch = await spool.DequeueBatchAsync(10, CancellationToken.None);
        Assert.Equal(Event(1), Assert.Single(batch).Event);

        await spool.CommitAsync(batch.Select(b => b.Id), CancellationToken.None);
        Assert.Equal(0, spool.Depth);
        Assert.Empty(await spool.DequeueBatchAsync(10, CancellationToken.None));
    }

    [Fact]
    public async Task Dequeue_OhneCommit_LiefertErneut()
    {
        using var spool = Open();
        await spool.EnqueueAsync(Event(1), CancellationToken.None);

        await spool.DequeueBatchAsync(10, CancellationToken.None);

        Assert.Single(await spool.DequeueBatchAsync(10, CancellationToken.None));
    }

    [Fact]
    public async Task Absturz_VorCommit_EventsUeberlebenNeustart()
    {
        using (var spool = Open())
        {
            await spool.EnqueueAsync(Event(1), CancellationToken.None);
            await spool.EnqueueAsync(Event(2), CancellationToken.None);
            var batch = await spool.DequeueBatchAsync(1, CancellationToken.None);
            await spool.CommitAsync(batch.Select(b => b.Id), CancellationToken.None);
        }

        using var reopened = Open();
        Assert.Equal(1, reopened.Depth);
        Assert.Equal(Event(2), Assert.Single(await reopened.DequeueBatchAsync(10, CancellationToken.None)).Event);
    }

    [Fact]
    public async Task Enqueue_DoppelterEventKey_WirdIgnoriert()
    {
        using var spool = Open();
        await spool.EnqueueAsync(Event(1), CancellationToken.None);
        await spool.EnqueueAsync(Event(1), CancellationToken.None);

        Assert.Equal(1, spool.Depth);
    }

    [Fact]
    public async Task Dequeue_FifoUndBatchgroesse()
    {
        using var spool = Open();
        foreach (var n in new[] { 3, 1, 2 })
            await spool.EnqueueAsync(Event(n), CancellationToken.None);

        var batch = await spool.DequeueBatchAsync(2, CancellationToken.None);

        Assert.Equal(["key-0003", "key-0001"], batch.Select(b => b.Event.EventKey));
    }

    [Fact]
    public async Task Voll_WirftSpoolFull_UndBehaeltVorhandeneEvents()
    {
        using var spool = Open(maxBytes: 1);
        await spool.EnqueueAsync(Event(1), CancellationToken.None);

        await Assert.ThrowsAsync<SpoolFullException>(() => spool.EnqueueAsync(Event(2), CancellationToken.None));
        Assert.Equal(1, spool.Depth);
    }

    [Fact]
    public async Task HighWaterMark_WirdGemeldet()
    {
        using var spool = Open(maxBytes: 10_000, highWaterPct: 1);
        Assert.False(spool.IsAboveHighWaterMark);

        await spool.EnqueueAsync(Event(1), CancellationToken.None);

        Assert.True(spool.IsAboveHighWaterMark);
    }

    [Fact]
    public async Task Commit_UnbekannteIds_IstUnschaedlich()
    {
        using var spool = Open();
        await spool.EnqueueAsync(Event(1), CancellationToken.None);

        await spool.CommitAsync([999], CancellationToken.None);

        Assert.Equal(1, spool.Depth);
    }
}
