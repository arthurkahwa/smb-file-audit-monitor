using System.Runtime.CompilerServices;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Reconciliation;

namespace SmbFileAuditMonitor.Shared.Tests.Reconciliation;

internal sealed class InMemoryBaselineStore : IBaselineStore
{
    private readonly Dictionary<int, BaselineManifest> _manifests = [];

    public int ReplaceCount { get; private set; }

    public Exception? FailOnReplace { get; set; }

    public Exception? FailOnApply { get; set; }

    public void Put(int shareId, BaselineManifest manifest) => _manifests[shareId] = manifest;

    public BaselineManifest? Get(int shareId) => _manifests.GetValueOrDefault(shareId);

    public Task<BaselineManifest?> LoadAsync(int shareId, int maxEntries, CancellationToken ct) =>
        Task.FromResult(_manifests.GetValueOrDefault(shareId));

    public Task ReplaceAsync(int shareId, BaselineManifest manifest, CancellationToken ct)
    {
        if (FailOnReplace is not null)
            throw FailOnReplace;
        ReplaceCount++;
        _manifests[shareId] = manifest;
        return Task.CompletedTask;
    }

    public Task ApplyAsync(int shareId, IReadOnlyList<BaselineEntry> upserts, IReadOnlyList<string> removed,
        CancellationToken ct)
    {
        if (FailOnApply is not null)
            throw FailOnApply;
        if (!_manifests.TryGetValue(shareId, out var manifest))
            return Task.CompletedTask;
        var entries = manifest.Entries.ToDictionary(e => e.CanonicalPath, StringComparer.Ordinal);
        foreach (var key in entries.Keys.Where(k => removed.Any(r => k == r || k.StartsWith(r + "\\", StringComparison.Ordinal))).ToList())
            entries.Remove(key);
        foreach (var e in upserts)
            entries[e.CanonicalPath] = e;
        _manifests[shareId] = manifest with { Entries = entries.Values.ToList() };
        return Task.CompletedTask;
    }
}

internal sealed class InMemoryCoverageStore : ICoverageStore
{
    private readonly Dictionary<int, ShareCoverage> _coverage = [];

    public ShareCoverage? Get(int shareId) => _coverage.GetValueOrDefault(shareId);

    public void Put(ShareCoverage coverage) => _coverage[coverage.ShareId] = coverage;

    public Task<ShareCoverage?> GetAsync(int shareId, CancellationToken ct) => Task.FromResult(Get(shareId));

    public Task AdvanceMonitoredAsync(int shareId, long recordId, DateTime monitoredOn, CancellationToken ct)
    {
        var current = Get(shareId) ?? new ShareCoverage(shareId, null, null, null, null, 0);
        if (current.LastSeenRecordId is { } seen && seen >= recordId)
            return Task.CompletedTask;
        _coverage[shareId] = current with { LastSeenRecordId = recordId, LastMonitoredOn = monitoredOn };
        return Task.CompletedTask;
    }

    public Task RecordReconciledAsync(int shareId, long? lastSeenRecordId, DateTime reconciledOn,
        DateTime reconstructedThroughOn, long knownLostRecords, CancellationToken ct)
    {
        var current = Get(shareId) ?? new ShareCoverage(shareId, null, null, null, null, 0);
        _coverage[shareId] = current with
        {
            LastSeenRecordId = lastSeenRecordId ?? current.LastSeenRecordId,
            LastReconciledOn = reconciledOn,
            ReconstructedThroughOn = reconstructedThroughOn,
            KnownLostRecords = knownLostRecords,
        };
        return Task.CompletedTask;
    }
}

internal sealed class FakeBackfillSource : ISecurityLogBackfillSource
{
    private readonly List<FileAccessParsed> _events = [];

    public SecurityLogExtent? Extent { get; set; }

    public Exception? Fail { get; set; }

    public long? RequestedAfter { get; private set; }

    public long? RequestedUpTo { get; private set; }

    public int ReadCount { get; private set; }

    public void Add(params FileAccessParsed[] events) => _events.AddRange(events);

    public Task<SecurityLogExtent?> GetExtentAsync(CancellationToken ct)
    {
        if (Fail is not null)
            throw Fail;
        return Task.FromResult(Extent);
    }

    public async IAsyncEnumerable<FileAccessParsed> ReadBackwardsAsync(
        long afterRecordId, long upToRecordId, [EnumeratorCancellation] CancellationToken ct)
    {
        ReadCount++;
        RequestedAfter = afterRecordId;
        RequestedUpTo = upToRecordId;
        if (Fail is not null)
            throw Fail;
        foreach (var e in _events.Where(e => e.RecordId > afterRecordId && e.RecordId <= upToRecordId).OrderByDescending(e => e.RecordId))
        {
            ct.ThrowIfCancellationRequested();
            yield return e;
            await Task.Yield();
        }
    }
}

internal sealed class RecordingSink : IReconciledEventSink
{
    public List<CorrelatedEvent> Events { get; } = [];

    public Exception? FailWith { get; set; }

    public int FailAtCount { get; set; } = int.MaxValue;

    public List<LogicalFsEvent> Deferred { get; } = [];

    public ValueTask DeferAsync(LogicalFsEvent e, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        Deferred.Add(e);
        return ValueTask.CompletedTask;
    }

    public ValueTask WriteAsync(CorrelatedEvent e, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (Events.Count >= FailAtCount && FailWith is not null)
            throw FailWith;
        Events.Add(e);
        return ValueTask.CompletedTask;
    }
}

internal sealed class FakeLiveBoundary(LiveBoundary? current) : ILiveBoundarySource
{
    public LiveBoundary? Current { get; } = current;
}

internal sealed class RecordingRunRecorder : IReconciliationRunRecorder
{
    public List<ReconciliationRunRecord> Runs { get; } = [];

    public Exception? Fail { get; set; }

    public Task RecordAsync(ReconciliationRunRecord run, CancellationToken ct)
    {
        if (Fail is not null)
            throw Fail;
        Runs.Add(run);
        return Task.CompletedTask;
    }
}

internal sealed class FakeHasher : IFileHasher
{
    public List<string> Hashed { get; } = [];

    public string? Hash(string path, long length, CancellationToken ct)
    {
        Hashed.Add(path);
        return "hash:" + path.ToLowerInvariant() + ":" + length;
    }
}
