using SmbFileAuditMonitor.Shared.Data;
using System.Collections.Concurrent;
using System.Threading.Channels;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>
/// Plattformneutraler Host der Erfassungspipeline (Spec 3b.4, 3b.7, 3b.8, 7.2):
/// Quellen → begrenzter <see cref="Channel{T}"/> (Backpressure) → Coalescer → Korrelator (Takt) →
/// Pseudonymisierung → durabler Spool → Drain in die Ledger-DB.
/// </summary>
/// <remarks>
/// <para>Ab der Pseudonymisierung existiert keine Klaridentität mehr; Status und Bericht enthalten nur Zähler.</para>
/// <para>Die Pseudonymisierung braucht keinen SQL-Zugriff (#40): Bei SQL-Ausfall läuft die Erfassung weiter,
/// der Drain holt <c>DataSubjects</c> und Ledger nach. Ist der Spool voll oder der lokale Identitätspuffer nicht
/// beschreibbar, pausiert die Erfassung: der Channel läuft voll, die Quellen warten. Es wird nichts verworfen.</para>
/// <para>Herunterfahren: keine neuen Ereignisse annehmen, Channel leeren, Coalescer und Korrelator per
/// <c>FlushAll</c> sofort leeren (ungepaarte Ereignisse mit Fallback-Zuordnung), Spool in die Ledger-DB leeren – alles innerhalb von
/// <see cref="CollectionPipelineOptions.ShutdownDeadlineMs"/>. Was danach im Spool liegt, bleibt durabel erhalten.</para>
/// </remarks>
public sealed class CollectionPipeline : IReconciledEventSink
{
    private readonly IRawFsEventSource[] _fsSources;
    private const int PermissionChangeEventId = 4670;

    private readonly ISecurityEventSource[] _securitySources;
    private readonly IEventCoalescer _coalescer;
    private readonly ICorrelator _correlator;
    private readonly AuditEventPseudonymizer _pseudonymizer;
    private readonly IEventOriginResolver _origins;
    private readonly IDurableSpool _spool;
    private readonly SpoolDrainer _drainer;
    private readonly CollectionPipelineOptions _options;
    private readonly TimeProvider _clock;
    private readonly IShareAccessEventSource[] _shareAccessSources;
    private readonly ClientAddressEnricher? _enricher;
    private readonly MoveDetector? _moveDetector;
    private readonly RecoveryCoordinator? _recovery;
    private readonly ISpoolObserver? _spoolObserver;

    private readonly CaptureGate _gate = new();
    private readonly ConcurrentQueue<CorrelatedEvent> _backlog = new();
    private Channel<CaptureItem>? _channel;
    private int _started;

    private long _captured;
    private long _spooled;
    private long _outOfScope;
    private long _rejected;
    private long _sourceFaults;
    private long _drainFaults;
    private long _stalls;
    private string? _lastStallReason;
    private long _lastFlushTicks;
    private long _deliveredSecurityTicks;

    /// <summary>Erzeugt die Pipeline; die Bausteine werden nicht übernommen (kein Dispose).</summary>
    /// <param name="shareAccessSources">5145-Quellen; nur mit <see cref="CollectionPipelineOptions.EnableFileShareAuditing"/> gelesen.</param>
    /// <param name="enricher">Pflicht bei <see cref="CollectionPipelineOptions.EnableFileShareAuditing"/>.</param>
    /// <param name="moveDetector">Pflicht bei <see cref="CollectionPipelineOptions.EnableMoveDetection"/>.</param>
    /// <param name="spoolObserver">Optionaler Beobachter des Spool-Ausgangs (Scrub-Journal).</param>
    /// <exception cref="ArgumentException">Ungültige Optionen oder fehlender Baustein zu einer aktivierten Option.</exception>
    public CollectionPipeline(
        IEnumerable<IRawFsEventSource> fsSources,
        IEnumerable<ISecurityEventSource> securitySources,
        IEventCoalescer coalescer,
        ICorrelator correlator,
        AuditEventPseudonymizer pseudonymizer,
        IEventOriginResolver origins,
        IDurableSpool spool,
        SpoolDrainer drainer,
        CollectionPipelineOptions options,
        TimeProvider clock,
        IEnumerable<IShareAccessEventSource>? shareAccessSources = null,
        ClientAddressEnricher? enricher = null,
        MoveDetector? moveDetector = null,
        RecoveryCoordinator? recovery = null,
        ISpoolObserver? spoolObserver = null)
    {
        ArgumentNullException.ThrowIfNull(fsSources);
        ArgumentNullException.ThrowIfNull(securitySources);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        _fsSources = fsSources.ToArray();
        _securitySources = securitySources.ToArray();
        _coalescer = coalescer ?? throw new ArgumentNullException(nameof(coalescer));
        _correlator = correlator ?? throw new ArgumentNullException(nameof(correlator));
        _pseudonymizer = pseudonymizer ?? throw new ArgumentNullException(nameof(pseudonymizer));
        _origins = origins ?? throw new ArgumentNullException(nameof(origins));
        _spool = spool ?? throw new ArgumentNullException(nameof(spool));
        _drainer = drainer ?? throw new ArgumentNullException(nameof(drainer));
        _options = options;
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));

        if (options.EnableFileShareAuditing && enricher is null)
            throw new ArgumentException("EnableFileShareAuditing erfordert einen ClientAddressEnricher.", nameof(enricher));
        if (options.EnableMoveDetection && moveDetector is null)
            throw new ArgumentException("EnableMoveDetection erfordert einen MoveDetector.", nameof(moveDetector));
        _enricher = options.EnableFileShareAuditing ? enricher : null;
        _moveDetector = options.EnableMoveDetection ? moveDetector : null;
        // Nicht markierte Server fragen 5145 gar nicht ab: die Quellen werden dann nie gelesen
        _shareAccessSources = _enricher is null ? [] : shareAccessSources?.ToArray() ?? [];
        _recovery = recovery;
        _spoolObserver = spoolObserver;
    }

    /// <summary>
    /// Nimmt ein per Reconciliation rekonstruiertes Ereignis entgegen (Spec 3b.6) und stellt es in den Rückstau, aus dem es
    /// pseudonymisiert und gespoolt wird. Wartet, solange der Rückstau die Kanalkapazität erreicht hat (Backpressure,
    /// begrenzter Speicher); verwirft nie.
    /// </summary>
    async ValueTask IReconciledEventSink.WriteAsync(CorrelatedEvent e, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(e);
        var interval = TimeSpan.FromMilliseconds(_options.TickIntervalMs);
        while (_backlog.Count >= _options.ChannelCapacity)
            await Task.Delay(interval, _clock, ct).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        EnqueueBacklog(e);
    }

    /// <inheritdoc />
    async ValueTask IReconciledEventSink.DeferAsync(LogicalFsEvent e, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(e);
        var channel = _channel ?? throw new InvalidOperationException("Die Pipeline läuft nicht.");
        await channel.Writer.WriteAsync(new RecoveredItem(e), ct).ConfigureAwait(false);
    }

    /// <summary>Aktueller Zustand für Heartbeat und Alarme.</summary>
    public PipelineStatus GetStatus()
    {
        var flush = Interlocked.Read(ref _lastFlushTicks);
        return new PipelineStatus(
            _channel?.Reader.Count ?? 0,
            _backlog.Count,
            _spool.Depth,
            _gate.IsPaused,
            _spool.IsAboveHighWaterMark,
            Interlocked.Read(ref _captured),
            Interlocked.Read(ref _spooled),
            Interlocked.Read(ref _outOfScope),
            Interlocked.Read(ref _rejected),
            Interlocked.Read(ref _sourceFaults),
            Interlocked.Read(ref _drainFaults),
            Interlocked.Read(ref _stalls),
            Volatile.Read(ref _lastStallReason),
            flush == 0 ? null : new DateTimeOffset(flush, TimeSpan.Zero),
            _recovery?.OverflowCount ?? 0,
            _recovery?.SecurityLogGapCount ?? 0,
            _recovery?.SuspectedGapCount ?? 0,
            _recovery?.RecoveredEventCount ?? 0,
            _recovery?.RescanFaultCount ?? 0,
            _recovery?.RescanSkippedCount ?? 0);
    }

    /// <summary>
    /// Läuft, bis <paramref name="stoppingToken"/> abgebrochen wird, und fährt dann geordnet mit Frist herunter.
    /// Nur einmal je Instanz aufrufbar. Ein bei Start vorhandener Spool-Bestand wird zuerst geschrieben (FIFO).
    /// </summary>
    /// <exception cref="InvalidOperationException">Die Pipeline wurde bereits gestartet.</exception>
    public async Task<PipelineShutdownReport> RunAsync(CancellationToken stoppingToken)
    {
        if (Interlocked.Exchange(ref _started, 1) == 1)
            throw new InvalidOperationException("Die Pipeline wurde bereits gestartet.");

        var channel = Channel.CreateBounded<CaptureItem>(new BoundedChannelOptions(_options.ChannelCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
            SingleWriter = false,
        });
        _channel = channel;

        using var abort = new CancellationTokenSource();
        var pumps = Task.WhenAll(
            _fsSources.Select(s => PumpAsync(s.ReadAsync, e => new FsItem(e), channel.Writer, stoppingToken, abort.Token))
                .Concat(_securitySources.Select(s =>
                    PumpAsync(s.ReadAsync, e => new SecurityItem(e), channel.Writer, stoppingToken, abort.Token)))
                .Concat(_shareAccessSources.Select(s =>
                    PumpAsync(s.ReadAsync, e => new ShareAccessItem(e), channel.Writer, stoppingToken, abort.Token)))
                .Concat(_recovery is null ? [] : [RecoveryPumpAsync(_recovery, channel.Writer, stoppingToken, abort.Token)]));
        var ingest = IngestAsync(channel.Reader, abort.Token);
        var tick = TickLoopAsync(ingest, abort.Token);
        var drain = DrainLoopAsync(tick, abort.Token);

        var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using (stoppingToken.Register(() => stopped.TrySetResult()).ConfigureAwait(false))
            await stopped.Task.ConfigureAwait(false);

        // Geordnetes Herunterfahren: Quellen sind über stoppingToken bereits angehalten
        using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(_options.ShutdownDeadlineMs), _clock);
        await using var onDeadline = deadline.Token.Register(abort.Cancel).ConfigureAwait(false);

        await SwallowCancellation(pumps).ConfigureAwait(false);
        channel.Writer.TryComplete();
        await SwallowCancellation(Task.WhenAll(ingest, tick, drain)).ConfigureAwait(false);

        var completed = ingest.IsCompletedSuccessfully && tick.IsCompletedSuccessfully && drain.IsCompletedSuccessfully;
        return new PipelineShutdownReport(completed, channel.Reader.Count, _backlog.Count, _spool.Depth,
            _coalescer.PendingCount + _correlator.PendingCount);
    }

    /// <summary>Überträgt eine Quelle in den Channel; Abstürze führen zum Neustart mit exponentiellem Backoff.</summary>
    private async Task PumpAsync<T>(
        Func<CancellationToken, IAsyncEnumerable<T>> read,
        Func<T, CaptureItem> wrap,
        ChannelWriter<CaptureItem> writer,
        CancellationToken stop,
        CancellationToken abort)
    {
        var backoff = TimeSpan.FromMilliseconds(_options.SourceRestartInitialBackoffMs);
        var maxBackoff = TimeSpan.FromMilliseconds(_options.SourceRestartMaxBackoffMs);

        while (!stop.IsCancellationRequested)
        {
            try
            {
                await foreach (var e in read(stop).WithCancellation(stop).ConfigureAwait(false))
                {
                    // Bereits abgeholte Ereignisse werden auch während des Herunterfahrens noch übergeben
                    await writer.WriteAsync(wrap(e), abort).ConfigureAwait(false);
                    Interlocked.Increment(ref _captured);
                    backoff = TimeSpan.FromMilliseconds(_options.SourceRestartInitialBackoffMs);
                }
                return;
            }
            catch (Exception) when (stop.IsCancellationRequested || abort.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _sourceFaults);
            }

            try
            {
                await Task.Delay(backoff, _clock, stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            backoff = backoff * 2 > maxBackoff ? maxBackoff : backoff * 2;
        }
    }

    /// <summary>
    /// Führt vorgemerkte Rescans nach FSW-Überlauf aus (Spec 3b.7) und reiht die rekonstruierten Ereignisse
    /// über den Channel ein (Backpressure, einziger Schreibpfad in die Engine).
    /// </summary>
    private async Task RecoveryPumpAsync(RecoveryCoordinator recovery, ChannelWriter<CaptureItem> writer,
        CancellationToken stop, CancellationToken abort)
    {
        var interval = TimeSpan.FromMilliseconds(_options.TickIntervalMs);
        try
        {
            while (!stop.IsCancellationRequested)
            {
                if (recovery.HasPendingGapChecks)
                    await Task.Run(() => recovery.ProcessPendingGaps(stop), stop).ConfigureAwait(false);
                if (recovery.HasPendingRescans)
                {
                    var events = await Task.Run(() => recovery.ProcessPendingRescans(stop), stop).ConfigureAwait(false);
                    foreach (var e in events)
                        await writer.WriteAsync(new RecoveredItem(e), abort).ConfigureAwait(false);
                }
                await Task.Delay(interval, _clock, stop).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Herunterfahren
        }
    }

    /// <summary>Einziger Leser des Channels; respektiert die Pause-Schranke.</summary>
    private async Task IngestAsync(ChannelReader<CaptureItem> reader, CancellationToken abort)
    {
        while (true)
        {
            await _gate.WaitAsync(abort).ConfigureAwait(false);
            if (!await reader.WaitToReadAsync(abort).ConfigureAwait(false))
                return;
            while (!_gate.IsPaused && reader.TryRead(out var item))
                Dispatch(item);
        }
    }

    /// <summary>Übergibt ein logisches Ereignis an den Korrelator und hält den Rescan-Zustand aktuell.</summary>
    private void AddLogical(LogicalFsEvent logical)
    {
        _recovery?.Observe(logical);
        _correlator.AddFsEvent(logical);
    }

    /// <summary>Merkt den höchsten an den Korrelator gelieferten Security-Zeitstempel (Freigabe bestätigter Lücken).</summary>
    private void RaiseDelivered(DateTime timestamp)
    {
        var ticks = timestamp.ToUniversalTime().Ticks;
        long current;
        while (ticks > (current = Interlocked.Read(ref _deliveredSecurityTicks)))
            Interlocked.CompareExchange(ref _deliveredSecurityTicks, ticks, current);
    }

    private void Dispatch(CaptureItem item)
    {
        try
        {
            switch (item)
            {
                case FsItem fs:
                    foreach (var logical in _coalescer.Push(fs.Event))
                        AddLogical(logical);
                    break;
                case RecoveredItem recovered:
                    _correlator.AddFsEvent(recovered.Event);
                    break;
                case SecurityItem sec:
                    // WatchPermissionChanges aus: 4670 nicht korrelieren, Zeitstempel aber weiter als zugestellt melden
                    if (_options.WatchPermissionChanges || sec.Event.EventId != PermissionChangeEventId)
                        _correlator.AddSecurityEvent(sec.Event);
                    RaiseDelivered(sec.Event.Timestamp);
                    break;
                case ShareAccessItem share:
                    // Reine Anreicherung: unbrauchbare 5145-Ereignisse werden still übergangen
                    _enricher?.Add(share.Event);
                    break;
            }
        }
        catch (ArgumentException)
        {
            // Unbrauchbares Rohereignis (z. B. leerer Pfad) – sichtbar über den Zähler, ohne Inhalt zu protokollieren
            Interlocked.Increment(ref _rejected);
        }
    }

    /// <summary>
    /// Takt: Coalescer-Fenster schließen, Korrelator leeren, Rückstau pseudonymisieren und spoolen.
    /// Beim Herunterfahren (Channel leer, Ingest beendet) werden Coalescer und Korrelator explizit geleert;
    /// der Takt endet, sobald kein Rückstau mehr bleibt.
    /// </summary>
    private async Task TickLoopAsync(Task ingest, CancellationToken abort)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(_options.TickIntervalMs), _clock);

        while (true)
        {
            await timer.WaitForNextTickAsync(abort).ConfigureAwait(false);
            var now = _clock.GetUtcNow();

            // Nach Ende des Ingest kommt nichts mehr hinzu: alles sofort emittieren statt Fenster abzuwarten
            var final = ingest.IsCompleted;
            foreach (var logical in final ? _coalescer.FlushAll() : _coalescer.Flush())
                AddLogical(logical);
            if (_recovery is not null)
                foreach (var gap in _recovery.TakeGaps(new DateTime(Interlocked.Read(ref _deliveredSecurityTicks), DateTimeKind.Utc)))
                    _correlator.MarkSecurityGap(gap.FromTimestamp, gap.ToTimestamp);
            foreach (var correlated in final ? _correlator.FlushAll() : _correlator.Drain())
                EnqueueBacklog(correlated);
            _enricher?.Purge();
            _moveDetector?.Purge();
            Interlocked.Exchange(ref _lastFlushTicks, now.UtcTicks);

            await SpoolBacklogAsync(abort).ConfigureAwait(false);

            if (final && _backlog.IsEmpty)
                return;
        }
    }

    /// <summary>
    /// Stellt das Ereignis in den Rückstau und ergänzt bei Bedarf einen synthetischen Move (Spec 3b.10).
    /// Delete und Create bleiben unverändert erhalten.
    /// </summary>
    private void EnqueueBacklog(CorrelatedEvent correlated)
    {
        _backlog.Enqueue(correlated);
        if (_moveDetector is null || !_origins.TryResolve(correlated.CanonicalPath, out var origin))
            return;
        foreach (var move in _moveDetector.Observe(origin.MonitoredShareId, correlated))
            _backlog.Enqueue(move);
    }

    /// <summary>Spoolt den Rückstau in Reihenfolge; bei Fehler bleibt das Ereignis vorn und die Erfassung pausiert.</summary>
    private async Task SpoolBacklogAsync(CancellationToken abort)
    {
        while (_backlog.TryPeek(out var e))
        {
            if (!_origins.TryResolve(e.CanonicalPath, out var origin))
            {
                _backlog.TryDequeue(out _);
                Interlocked.Increment(ref _outOfScope);
                _spoolObserver?.OnOutOfScope(e);
                continue;
            }

            PendingAuditEvent pending;
            try
            {
                pending = await _pseudonymizer.CreateAsync(e, origin, abort, _enricher?.Find(e)).ConfigureAwait(false);
                await _spool.EnqueueAsync(pending, abort).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Spool voll oder Identitätspuffer nicht beschreibbar: nichts verwerfen, Erfassung anhalten
                if (!_gate.IsPaused)
                    Interlocked.Increment(ref _stalls);
                Volatile.Write(ref _lastStallReason, SqlErrorDescription.Describe(ex));
                _gate.Pause();
                return;
            }

            _backlog.TryDequeue(out _);
            Interlocked.Increment(ref _spooled);
            _spoolObserver?.OnSpooled(e, pending);
        }
        _gate.Resume();
    }

    /// <summary>Leert den Spool in die Ledger-DB; endet beim Herunterfahren, sobald der Takt fertig und der Spool leer ist.</summary>
    private async Task DrainLoopAsync(Task tick, CancellationToken abort)
    {
        var interval = TimeSpan.FromMilliseconds(_options.DrainIntervalMs);
        while (true)
        {
            var progressed = false;
            DrainResult result = default!;
            try
            {
                result = await _drainer.DrainOnceAsync(abort).ConfigureAwait(false);
                progressed = result.Written + result.DeadLettered > 0 && result.Pending > 0;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Interlocked.Increment(ref _drainFaults);
            }

            if (tick.IsCompleted && _spool.Depth == 0)
                return;
            // Bei transientem Fehler: mindestens MinimumBackOffAfterTransient warten,
            // sonst das normale Drain-Intervall (#31).
            var delay = result.BackOffOn.HasValue && result.BackOffOn.Value > interval
                ? result.BackOffOn.Value
                : interval;
            if (!progressed)
                await Task.Delay(delay, _clock, abort).ConfigureAwait(false);
        }
    }

    private static async Task SwallowCancellation(Task task)
    {
        try
        {
            await task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Fristablauf – Ergebnis wird über den Bericht sichtbar
        }
    }

    private abstract record CaptureItem;

    private sealed record FsItem(RawFsEvent Event) : CaptureItem;

    private sealed record SecurityItem(SecurityAuditEvent Event) : CaptureItem;

    private sealed record ShareAccessItem(ShareAccessParsed Event) : CaptureItem;
    private sealed record RecoveredItem(LogicalFsEvent Event) : CaptureItem;
}
