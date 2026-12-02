using Microsoft.Extensions.Time.Testing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Tests.Sources;

/// <summary>
/// Puffer zwischen <c>FileSystemWatcher</c>-Callback und Pipeline: begrenzt, blockiert den Callback nie,
/// meldet jeden Verlust als eigenes Überlaufsignal (für die Rescan-Logik aus #19).
/// </summary>
public class RawFsEventQueueTests
{
    private const string Root = @"D:\Shares\Finance";
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 10, 19, 8, 0, 0, TimeSpan.Zero));
    private readonly RecordingOverflowObserver _observer = new();

    private RawFsEventQueue Create(int capacity = 4) => new(Root, capacity, _observer, _clock);

    private static RawFsEvent Ev(string name) =>
        new($@"{Root}\{name}", FsChangeKind.Created, new DateTime(2026, 10, 19, 8, 0, 0, DateTimeKind.Utc));

    [Fact]
    public async Task Ereignisse_kommen_in_Reihenfolge_an()
    {
        var queue = Create();
        queue.Post(Ev("a"));
        queue.Post(Ev("b"));
        queue.Complete();

        var read = await ReadAll(queue);

        Assert.Equal([Ev("a"), Ev("b")], read);
        Assert.Empty(_observer.Signals);
    }

    [Fact]
    public async Task Voller_Puffer_verwirft_und_meldet_einen_Überlauf_pro_Episode()
    {
        var queue = Create(capacity: 1);
        queue.Post(Ev("a"));
        queue.Post(Ev("b"));
        queue.Post(Ev("c"));

        var signal = Assert.Single(_observer.Signals);
        Assert.Equal(new FsOverflowSignal(Root, FsOverflowReason.QueueFull, _clock.GetUtcNow().UtcDateTime), signal);
        Assert.Equal(2, queue.DroppedEvents);

        // Nach erfolgreichem Schreiben beginnt eine neue Episode
        queue.Complete();
        Assert.Equal([Ev("a")], await ReadAll(queue));
    }

    [Fact]
    public void Neue_Episode_nach_Entlastung_meldet_erneut()
    {
        var queue = Create(capacity: 1);
        queue.Post(Ev("a"));
        queue.Post(Ev("b"));
        Assert.True(queue.TryTake(out _));
        queue.Post(Ev("c"));
        queue.Post(Ev("d"));

        Assert.Equal(2, _observer.Signals.Count);
        Assert.Equal(2, queue.DroppedEvents);
    }

    [Fact]
    public void Pufferüberlauf_des_Watchers_wird_gemeldet()
    {
        var queue = Create();

        queue.ReportBufferOverflow();

        Assert.Equal([new FsOverflowSignal(Root, FsOverflowReason.BufferOverflow, _clock.GetUtcNow().UtcDateTime)], _observer.Signals);
    }

    [Fact]
    public async Task Fehler_meldet_Signal_und_beendet_den_Leser_mit_der_Ausnahme()
    {
        var queue = Create();
        queue.Post(Ev("a"));
        var failure = new IOException("Freigabe nicht erreichbar");

        queue.Fail(failure);

        Assert.Equal(FsOverflowReason.WatcherFailed, Assert.Single(_observer.Signals).Reason);
        var thrown = await Assert.ThrowsAsync<IOException>(() => ReadAll(queue));
        Assert.Same(failure, thrown);
    }

    [Fact]
    public async Task Nach_Abschluss_werden_Ereignisse_ignoriert()
    {
        var queue = Create();
        queue.Complete();

        queue.Post(Ev("spät"));

        Assert.Empty(await ReadAll(queue));
        Assert.Empty(_observer.Signals);
        Assert.Equal(0, queue.DroppedEvents);
    }

    [Fact]
    public async Task Abbruch_beendet_das_Lesen()
    {
        var queue = Create();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in queue.ReadAllAsync(cts.Token)) { }
        });
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Kapazität_muss_positiv_sein(int capacity)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new RawFsEventQueue(Root, capacity, _observer, _clock));
    }

    private static async Task<List<RawFsEvent>> ReadAll(RawFsEventQueue queue)
    {
        var list = new List<RawFsEvent>();
        await foreach (var e in queue.ReadAllAsync(CancellationToken.None))
            list.Add(e);
        return list;
    }

    private sealed class RecordingOverflowObserver : IFsOverflowObserver
    {
        public List<FsOverflowSignal> Signals { get; } = [];
        public void OnOverflow(FsOverflowSignal signal) => Signals.Add(signal);
    }
}
