using System.Runtime.CompilerServices;
using System.Threading.Channels;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.Shared.Tests.Pipeline;

/// <summary>Testquelle auf Basis eines unbegrenzten Channels; zählt, wie viele Ereignisse abgeholt wurden.</summary>
internal class FakeSource<T>
{
    private readonly Channel<T> _channel = Channel.CreateUnbounded<T>();
    private int _pulled;

    /// <summary>Anzahl der von der Pipeline abgeholten Ereignisse.</summary>
    public int Pulled => Volatile.Read(ref _pulled);

    public void Push(params T[] items)
    {
        foreach (var item in items)
            _channel.Writer.TryWrite(item);
    }

    public async IAsyncEnumerable<T> ReadAsync([EnumeratorCancellation] CancellationToken ct)
    {
        await foreach (var item in _channel.Reader.ReadAllAsync(ct))
        {
            Interlocked.Increment(ref _pulled);
            yield return item;
        }
    }
}

internal sealed class FakeFsSource : FakeSource<RawFsEvent>, IRawFsEventSource;

internal sealed class FakeSecuritySource : FakeSource<SecurityAuditEvent>, ISecurityEventSource;

/// <summary>Quelle, deren erster Aufruf mit einem Fehler abbricht; danach liefert sie normal.</summary>
internal sealed class FlakyFsSource(RawFsEvent afterRestart) : IRawFsEventSource
{
    private int _calls;

    public async IAsyncEnumerable<RawFsEvent> ReadAsync([EnumeratorCancellation] CancellationToken ct)
    {
        if (Interlocked.Increment(ref _calls) == 1)
            throw new IOException("Watcher abgestürzt");
        yield return afterRestart;
        await Task.Delay(Timeout.Infinite, ct);
    }
}

/// <summary>Spool im Speicher mit fester Kapazität (Anzahl Einträge).</summary>
internal sealed class InMemorySpool(int capacity = int.MaxValue) : IDurableSpool
{
    private readonly List<SpooledEvent> _items = [];
    private long _nextId;

    public List<PendingAuditEvent> Snapshot()
    {
        lock (_items)
            return _items.Select(i => i.Event).ToList();
    }

    public long Depth
    {
        get
        {
            lock (_items)
                return _items.Count;
        }
    }

    public bool IsAboveHighWaterMark => Depth * 100 >= (long)capacity * 80;

    public Task EnqueueAsync(PendingAuditEvent e, CancellationToken ct)
    {
        lock (_items)
        {
            if (_items.Any(i => i.Event.EventKey == e.EventKey))
                return Task.CompletedTask;
            if (_items.Count >= capacity)
                throw new SpoolFullException();
            _items.Add(new SpooledEvent(++_nextId, e));
        }
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<SpooledEvent>> DequeueBatchAsync(int max, CancellationToken ct)
    {
        lock (_items)
            return Task.FromResult<IReadOnlyList<SpooledEvent>>(_items.Take(max).ToList());
    }

    public Task CommitAsync(IEnumerable<long> ids, CancellationToken ct)
    {
        var set = ids.ToHashSet();
        lock (_items)
            _items.RemoveAll(i => set.Contains(i.Id));
        return Task.CompletedTask;
    }
}

/// <summary>Schreiber-Fake; <see cref="Fail"/> simuliert eine nicht erreichbare Ledger-DB (transient).</summary>
internal sealed class RecordingWriter : IAuditEventWriter
{
    private readonly List<LedgerAuditEvent> _written = [];

    public volatile bool Fail;

    public List<LedgerAuditEvent> Written
    {
        get
        {
            lock (_written)
                return [.. _written];
        }
    }

    public Task<int> WriteBatchAsync(IReadOnlyList<LedgerAuditEvent> batch, CancellationToken ct)
    {
        if (Fail)
            throw new TimeoutException("SQL nicht erreichbar");
        lock (_written)
        {
            var fresh = batch.Where(b => _written.All(w => w.EventKey != b.EventKey)).ToList();
            _written.AddRange(fresh);
            return Task.FromResult(fresh.Count);
        }
    }
}

internal sealed class RecordingDeadLetters : IDeadLetterSink
{
    public List<(PendingAuditEvent Event, string Reason)> Items { get; } = [];

    public Task WriteAsync(PendingAuditEvent e, string reason, CancellationToken ct)
    {
        lock (Items)
            Items.Add((e, reason));
        return Task.CompletedTask;
    }
}

internal sealed class NeverExists : IPathExistence
{
    public bool Exists(string path) => false;
}
