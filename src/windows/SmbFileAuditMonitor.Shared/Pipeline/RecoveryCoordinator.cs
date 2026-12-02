using System.Collections.Concurrent;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>
/// Lücke im Security-Log: fehlende RecordIds und das betroffene Zeitfenster (Spec 3b.7).
/// Enthält keine Datei- oder Benutzerdaten.
/// </summary>
/// <param name="FromRecordId">Erste fehlende RecordId.</param>
/// <param name="ToRecordId">Letzte fehlende RecordId.</param>
/// <param name="FromTimestamp">Beginn des betroffenen Fensters (UTC); höchstens die konfigurierte Maximaldauer vor
/// <paramref name="ToTimestamp"/>.</param>
/// <param name="ToTimestamp">Zeitstempel des ersten Ereignisses nach der Lücke (UTC).</param>
/// <param name="LostRecordCount">Im Protokoll nicht mehr vorhandene Einträge; 0, wenn die Prüfung nicht möglich war.</param>
public sealed record SecurityLogGap(
    long FromRecordId, long ToRecordId, DateTime FromTimestamp, DateTime ToTimestamp, long LostRecordCount = 0);

/// <summary>
/// Verbindet die Quellensignale mit der Pipeline (Spec 3b.7, Metriken <c>WatcherOverflow</c> und
/// <c>SecurityLogGap</c>): Als <see cref="IFsOverflowObserver"/> merkt er betroffene Wurzeln für den Rescan vor,
/// als <see cref="ISecurityEventObserver"/> erkennt er Lücken in den RecordIds. Die Callbacks sind schnell und
/// nicht blockierend; der eigentliche Rescan läuft über <see cref="ProcessPendingRescans"/> in der Pipeline.
/// </summary>
public sealed class RecoveryCoordinator : IFsOverflowObserver, ISecurityEventObserver
{
    private static readonly TimeSpan DefaultRetryDelay = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan DefaultMaxGapWindow = TimeSpan.FromSeconds(30);
    private const int MaxHeldGaps = 256;

    private readonly SubtreeRescanner _rescanner;
    private readonly RecordIdGapDetector _detector;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _retryDelay;
    private readonly ConcurrentDictionary<string, PendingRescan> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly IRecordRangeProbe? _probe;
    private readonly TimeSpan _maxGapWindow;
    private readonly ConcurrentQueue<SecurityLogGap> _suspects = new();
    private readonly List<SecurityLogGap> _confirmed = [];
    private readonly Lock _logLock = new();
    private DateTime? _lastTimestamp;

    private long _overflows;
    private long _gapCount;
    private long _suspected;
    private long _recovered;
    private long _rescanFaults;
    private long _rescanSkipped;

    /// <summary>Erzeugt den Koordinator.</summary>
    public RecoveryCoordinator(SubtreeRescanner rescanner, RecordIdGapDetector detector, TimeProvider clock,
        TimeSpan? retryDelay = null, IRecordRangeProbe? probe = null, TimeSpan? maxGapWindow = null)
    {
        if (maxGapWindow is { } max)
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(max, TimeSpan.Zero);
        _probe = probe;
        _maxGapWindow = maxGapWindow ?? DefaultMaxGapWindow;
        _rescanner = rescanner ?? throw new ArgumentNullException(nameof(rescanner));
        _detector = detector ?? throw new ArgumentNullException(nameof(detector));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _retryDelay = retryDelay ?? DefaultRetryDelay;
    }

    /// <summary>Anzahl gemeldeter Überläufe (Metrik <c>WatcherOverflow</c>).</summary>
    public long OverflowCount => Interlocked.Read(ref _overflows);

    /// <summary>Anzahl RecordId-Sprünge, die (noch) nicht als Verlust bestätigt sind; ändern die Zuordnung nicht.</summary>
    public long SuspectedGapCount => Interlocked.Read(ref _suspected);

    /// <summary>Anzahl bestätigter Security-Log-Lücken (Metrik <c>SecurityLogGap</c>).</summary>
    public long SecurityLogGapCount => Interlocked.Read(ref _gapCount);

    /// <summary>Anzahl per Rescan rekonstruierter Ereignisse.</summary>
    public long RecoveredEventCount => Interlocked.Read(ref _recovered);

    /// <summary>Anzahl fehlgeschlagener Rescans.</summary>
    public long RescanFaultCount => Interlocked.Read(ref _rescanFaults);

    /// <summary>Anzahl beim Rescan übersprungener, nicht auflistbarer Verzeichnisse (deren Zustand blieb unverändert).</summary>
    public long RescanSkippedCount => Interlocked.Read(ref _rescanSkipped);

    /// <summary>Ob noch Verdachtsfälle auf die Bestätigung durch die Sonde warten.</summary>
    public bool HasPendingGapChecks => !_suspects.IsEmpty;

    /// <summary>Ob noch Wurzeln auf einen Rescan warten.</summary>
    public bool HasPendingRescans => !_pending.IsEmpty;

    /// <summary>Erfasst den Ausgangszustand einer Wurzel (siehe <see cref="SubtreeRescanner.Baseline"/>).</summary>
    public void Baseline(string root, CancellationToken ct) => _rescanner.Baseline(root, ct);

    /// <summary>Hält den bekannten Zustand nach einem normal gelieferten Ereignis aktuell.</summary>
    public void Observe(LogicalFsEvent e) => _rescanner.Observe(e);

    /// <inheritdoc />
    public void OnOverflow(FsOverflowSignal signal)
    {
        ArgumentNullException.ThrowIfNull(signal);
        Interlocked.Increment(ref _overflows);
        _pending.AddOrUpdate(signal.RootPath,
            _ => new PendingRescan(signal.Timestamp, default),
            (_, old) => old with { OverflowOn = old.OverflowOn <= signal.Timestamp ? old.OverflowOn : signal.Timestamp });
    }

    /// <inheritdoc />
    public void OnParsed(SecurityEventParseResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var (recordId, timestamp) = result switch
        {
            FileAccessParsed a => ((long?)a.RecordId, (DateTime?)a.Event.Timestamp),
            ShareAccessParsed s => (s.RecordId, s.Timestamp),
            ParseFailed f => (f.RecordId, null),
            _ => (null, null),
        };
        if (recordId is not { } id)
            return;

        lock (_logLock)
        {
            var observation = _detector.Observe(id);
            var at = timestamp ?? _clock.GetUtcNow().UtcDateTime;
            if (observation.Kind is RecordIdSequence.Gap or RecordIdSequence.LogReset && observation.HasMissingRange)
            {
                Interlocked.Increment(ref _suspected);
                var from = _lastTimestamp ?? at;
                if (at - from > _maxGapWindow)
                    from = at - _maxGapWindow;
                _suspects.Enqueue(new SecurityLogGap(observation.MissingFrom, observation.MissingTo, from, at));
            }
            if (observation.Kind != RecordIdSequence.OutOfOrder)
                _lastTimestamp = at;
        }
    }

    /// <summary>
    /// Prüft die Verdachtsfälle mit der Sonde. Bestätigt wird nur, wenn Einträge des Bereichs im Protokoll nicht mehr
    /// existieren oder die Prüfung nicht möglich ist bzw. fehlschlägt. Ohne Sonde bleibt es beim Verdacht.
    /// </summary>
    public void ProcessPendingGaps(CancellationToken ct)
    {
        while (_suspects.TryDequeue(out var suspect))
        {
            ct.ThrowIfCancellationRequested();
            if (_probe is null)
                continue;

            RecordRangeProbeResult? probed;
            try
            {
                probed = _probe.Probe(suspect.FromRecordId, suspect.ToRecordId, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                probed = null;
            }

            if (probed is { Lost: 0 })
                continue;

            Interlocked.Increment(ref _gapCount);
            lock (_confirmed)
            {
                _confirmed.Add(suspect with { LostRecordCount = probed?.Lost ?? 0 });
                if (_confirmed.Count > MaxHeldGaps)
                    _confirmed.RemoveAt(0);
            }
        }
    }

    /// <summary>
    /// Entnimmt bestätigte Lücken, deren abschließendes Ereignis bereits an den Korrelator geliefert wurde
    /// (<see cref="SecurityLogGap.ToTimestamp"/> höchstens <paramref name="deliveredUpTo"/>).
    /// </summary>
    public IReadOnlyList<SecurityLogGap> TakeGaps(DateTime deliveredUpTo)
    {
        lock (_confirmed)
        {
            var due = _confirmed.Where(g => g.ToTimestamp <= deliveredUpTo).ToList();
            _confirmed.RemoveAll(due.Contains);
            return due;
        }
    }

    /// <summary>
    /// Führt die vorgemerkten Rescans aus und liefert die rekonstruierten Ereignisse. Schlägt ein Rescan fehl,
    /// bleibt die Wurzel vorgemerkt und wird nach der Wiederholungsfrist erneut versucht.
    /// </summary>
    public IReadOnlyList<LogicalFsEvent> ProcessPendingRescans(CancellationToken ct)
    {
        var result = new List<LogicalFsEvent>();
        foreach (var (root, request) in _pending.ToArray())
        {
            ct.ThrowIfCancellationRequested();
            var now = _clock.GetUtcNow();
            if (request.RetryOn > now)
                continue;

            // Neue Überläufe während des Scans hinterlassen einen neuen Eintrag und lösen einen weiteren Rescan aus
            _pending.TryRemove(new KeyValuePair<string, PendingRescan>(root, request));
            try
            {
                var events = _rescanner.Rescan(root, request.OverflowOn, ct, out var skipped);
                Interlocked.Add(ref _rescanSkipped, skipped);
                Interlocked.Add(ref _recovered, events.Count);
                result.AddRange(events);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Interlocked.Increment(ref _rescanFaults);
                _pending.AddOrUpdate(root, new PendingRescan(request.OverflowOn, now + _retryDelay),
                    (_, current) => current with { OverflowOn = request.OverflowOn });
            }
        }
        return result;
    }

    private readonly record struct PendingRescan(DateTime OverflowOn, DateTimeOffset RetryOn);
}
