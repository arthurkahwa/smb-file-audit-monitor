using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.Shared.Reconciliation;

/// <summary>Stabiler Stand der Live-Überwachung.</summary>
/// <param name="RecordId">Höchste gesehene Security-Log-RecordId.</param>
/// <param name="MonitoredOn">Zeitpunkt der Beobachtung (UTC, Uhr des Dienstes).</param>
public readonly record struct CoverageSnapshot(long RecordId, DateTime MonitoredOn);

/// <summary>
/// Führt den Coverage-Watermark der Live-Überwachung (Spec 3b.6). Konservativ: Ein Stand gilt erst nach einer Karenzzeit
/// als stabil, weil beobachtete Einträge noch im Channel, im Korrelator oder im Rückstau liegen können. Bei ungesunder
/// Pipeline (Pause, Rückstau) werden die gemerkten Stände verworfen. Vor <see cref="Arm"/> (Übergabe nach dem
/// Abgleich) wird nichts festgehalten, damit die Live-Erfassung den Watermark nie über die Ausfallzeit hinweg schiebt.
/// Speicher ist durch <c>maxSnapshots</c> begrenzt; thread-sicher.
/// </summary>
public sealed class CoverageTracker : ISecurityEventObserver
{
    private static readonly TimeSpan SnapshotResolution = TimeSpan.FromSeconds(1);

    private readonly TimeProvider _clock;
    private readonly TimeSpan _lag;
    private readonly int _maxSnapshots;
    private readonly Lock _lock = new();
    private readonly Queue<CoverageSnapshot> _snapshots = new();
    private bool _armed;
    private long _highest = -1;
    private DateTime _lastSnapshotOn = DateTime.MinValue;
    private DateTime _blockedUntil = DateTime.MinValue;

    /// <summary>Erzeugt den Tracker.</summary>
    /// <param name="lag">Karenzzeit, nach der ein beobachteter Stand als verarbeitet gilt.</param>
    /// <param name="maxSnapshots">Obergrenze gemerkter Stände.</param>
    public CoverageTracker(TimeProvider clock, TimeSpan lag, int maxSnapshots = 1_024)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(lag, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxSnapshots, 1);
        _lag = lag;
        _maxSnapshots = maxSnapshots;
    }

    /// <summary>Beginnt mit der Festhaltung (nach erfolgreicher Übergabe der Reconciliation).</summary>
    public void Arm()
    {
        lock (_lock)
            _armed = true;
    }

    /// <summary>Meldet die Gesundheit der Pipeline; ungesund verwirft Stände und sperrt für die Karenzzeit.</summary>
    public void ReportPipelineHealth(bool healthy)
    {
        if (healthy)
            return;
        lock (_lock)
        {
            _snapshots.Clear();
            _blockedUntil = Now() + _lag;
        }
    }

    /// <inheritdoc />
    public void OnParsed(SecurityEventParseResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var recordId = result switch
        {
            FileAccessParsed a => (long?)a.RecordId,
            ShareAccessParsed s => s.RecordId,
            ParseFailed f => f.RecordId,
            _ => null,
        };
        if (recordId is not { } id)
            return;

        lock (_lock)
        {
            if (!_armed)
                return;
            var now = Now();
            if (id > _highest)
                _highest = id;
            if (now < _blockedUntil || now - _lastSnapshotOn < SnapshotResolution || _snapshots.Count >= _maxSnapshots)
                return;
            _snapshots.Enqueue(new CoverageSnapshot(_highest, now));
            _lastSnapshotOn = now;
        }
    }

    /// <summary>Entnimmt den neuesten Stand, der älter als die Karenzzeit ist; <c>null</c>, wenn keiner vorliegt.</summary>
    public CoverageSnapshot? TakeStable()
    {
        lock (_lock)
        {
            var limit = Now() - _lag;
            CoverageSnapshot? stable = null;
            while (_snapshots.Count > 0 && _snapshots.Peek().MonitoredOn <= limit)
                stable = _snapshots.Dequeue();
            return stable;
        }
    }

    /// <summary>Schreibt den stabilen Stand für alle Freigaben fort (monoton im Speicher).</summary>
    public async Task FlushAsync(IEnumerable<int> shareIds, ICoverageStore store, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(shareIds);
        ArgumentNullException.ThrowIfNull(store);
        if (TakeStable() is not { } stable)
            return;
        foreach (var shareId in shareIds)
            await store.AdvanceMonitoredAsync(shareId, stable.RecordId, stable.MonitoredOn, ct).ConfigureAwait(false);
    }

    private DateTime Now() => _clock.GetUtcNow().UtcDateTime;
}
