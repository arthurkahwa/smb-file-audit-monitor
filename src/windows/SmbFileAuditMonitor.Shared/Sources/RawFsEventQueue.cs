using System.Threading.Channels;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>
/// Begrenzter Puffer zwischen den <c>FileSystemWatcher</c>-Callbacks einer Freigabe und der Pipeline (Spec 3b.7).
/// </summary>
/// <remarks>
/// <para>Der Callback wird nie blockiert: ein blockierter Callback ließe nur den internen Watcher-Puffer
/// überlaufen. Ist der Puffer voll, wird verworfen und – einmal pro Episode – ein
/// <see cref="FsOverflowReason.QueueFull"/>-Signal gemeldet; der Rescan (#19) stellt die Änderungen wieder her.</para>
/// <para>Thread-sicher für beliebig viele Schreiber und einen Leser.</para>
/// </remarks>
public sealed class RawFsEventQueue
{
    private readonly string _rootPath;
    private readonly IFsOverflowObserver _observer;
    private readonly TimeProvider _clock;
    private readonly Channel<RawFsEvent> _channel;
    private long _dropped;
    private int _inDropEpisode;
    private int _completed;

    /// <summary>Erzeugt den Puffer.</summary>
    /// <param name="rootPath">Überwachte Wurzel; wird in Überlaufsignalen gemeldet.</param>
    /// <param name="capacity">Maximale Anzahl gepufferter Ereignisse.</param>
    /// <param name="observer">Empfänger der Überlaufsignale.</param>
    /// <param name="clock">Zeitquelle der Signale.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="capacity"/> ist kleiner als 1.</exception>
    public RawFsEventQueue(string rootPath, int capacity, IFsOverflowObserver observer, TimeProvider clock)
    {
        ArgumentException.ThrowIfNullOrEmpty(rootPath);
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _rootPath = rootPath;
        _observer = observer ?? throw new ArgumentNullException(nameof(observer));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _channel = Channel.CreateBounded<RawFsEvent>(new BoundedChannelOptions(capacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false,
        });
    }

    /// <summary>Anzahl der wegen vollem Puffer verworfenen Ereignisse.</summary>
    public long DroppedEvents => Interlocked.Read(ref _dropped);

    /// <summary>Nimmt ein Ereignis an, ohne zu blockieren; nach <see cref="Complete"/> wird es ignoriert.</summary>
    public void Post(RawFsEvent e)
    {
        ArgumentNullException.ThrowIfNull(e);
        if (Volatile.Read(ref _completed) != 0)
            return;

        if (_channel.Writer.TryWrite(e))
        {
            Volatile.Write(ref _inDropEpisode, 0);
            return;
        }

        // Schreiben kann auch scheitern, weil gerade abgeschlossen wurde – das ist kein Verlust.
        if (Volatile.Read(ref _completed) != 0)
            return;

        Interlocked.Increment(ref _dropped);
        if (Interlocked.Exchange(ref _inDropEpisode, 1) == 0)
            Signal(FsOverflowReason.QueueFull);
    }

    /// <summary>Meldet einen Überlauf des internen Watcher-Puffers; der Puffer bleibt offen.</summary>
    public void ReportBufferOverflow() => Signal(FsOverflowReason.BufferOverflow);

    /// <summary>
    /// Meldet einen Watcher-Ausfall und beendet den Puffer mit <paramref name="error"/>; der Leser erhält
    /// die Ausnahme, damit die Pipeline die Quelle neu startet.
    /// </summary>
    public void Fail(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        if (Interlocked.Exchange(ref _completed, 1) != 0)
            return;
        Signal(FsOverflowReason.WatcherFailed);
        _channel.Writer.TryComplete(error);
    }

    /// <summary>Beendet den Puffer regulär; bereits gepufferte Ereignisse werden noch geliefert.</summary>
    public void Complete()
    {
        if (Interlocked.Exchange(ref _completed, 1) != 0)
            return;
        _channel.Writer.TryComplete();
    }

    /// <summary>Entnimmt ein Ereignis ohne zu warten.</summary>
    public bool TryTake(out RawFsEvent e) => _channel.Reader.TryRead(out e!);

    /// <summary>Liefert alle Ereignisse bis zum Abschluss; nach <see cref="Fail"/> wird dessen Ausnahme geworfen.</summary>
    public IAsyncEnumerable<RawFsEvent> ReadAllAsync(CancellationToken ct) => _channel.Reader.ReadAllAsync(ct);

    private void Signal(FsOverflowReason reason) =>
        _observer.OnOverflow(new FsOverflowSignal(_rootPath, reason, _clock.GetUtcNow().UtcDateTime));
}
