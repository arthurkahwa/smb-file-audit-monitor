using System.Diagnostics;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Spool;

namespace SmbFileAuditMonitor.Shared.Telemetry;

// Dekoratoren: messen an den Schnittstellen, ohne die Bausteine selbst zu ändern. Verhalten und Ausnahmen bleiben unverändert.

/// <summary>Misst Latenz und Batchgröße des Ledger-Inserts und startet den Span <c>ledger.insert</c>.</summary>
public sealed class MeteredAuditEventWriter(IAuditEventWriter inner, AuditMetrics metrics) : IAuditEventWriter
{
    /// <inheritdoc />
    public async Task<int> WriteBatchAsync(IReadOnlyList<LedgerAuditEvent> batch, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(batch);
        using var span = AuditTelemetry.Source.StartActivity("ledger.insert");
        span?.SetTag("batch.size", batch.Count);
        var started = Stopwatch.GetTimestamp();
        try
        {
            var written = await inner.WriteBatchAsync(batch, ct).ConfigureAwait(false);
            metrics.SqlWrite(Stopwatch.GetElapsedTime(started), batch.Count);
            span?.SetTag("rows.inserted", written);
            return written;
        }
        catch (Exception ex)
        {
            metrics.SqlWrite(Stopwatch.GetElapsedTime(started), null);
            span?.SetStatus(ActivityStatusCode.Error, ex.GetType().Name);
            throw;
        }
    }
}

/// <summary>Zählt geschriebene Dead-Letter-Einträge.</summary>
public sealed class MeteredDeadLetterSink(IDeadLetterSink inner, AuditMetrics metrics) : IDeadLetterSink
{
    /// <inheritdoc />
    public async Task WriteAsync(PendingAuditEvent e, string reason, CancellationToken ct)
    {
        await inner.WriteAsync(e, reason, ct).ConfigureAwait(false);
        metrics.DeadLetter("written");
    }
}

/// <summary>
/// Zählt korrelierte Ereignisse je <see cref="AttributionState"/> (Trefferquote, „% NoSubject“) und verworfene
/// Änderungszeit-Meldungen auf Ordnern (#50) als Zuwachs.
/// </summary>
public sealed class MeteredCorrelator(ICorrelator inner, AuditMetrics metrics) : ICorrelator
{
    private long _reportedDropped;
    private long _reportedReads;

    /// <inheritdoc />
    public long DroppedDirectoryTimestampUpdates => inner.DroppedDirectoryTimestampUpdates;

    /// <inheritdoc />
    public long DroppedUnpairedReads => inner.DroppedUnpairedReads;

    /// <inheritdoc />
    public int PendingCount => inner.PendingCount;

    /// <inheritdoc />
    public void AddFsEvent(LogicalFsEvent e) => inner.AddFsEvent(e);

    /// <inheritdoc />
    public void AddSecurityEvent(SecurityAuditEvent e) => inner.AddSecurityEvent(e);

    /// <inheritdoc />
    public IReadOnlyList<CorrelatedEvent> Drain() => Count(inner.Drain());

    /// <inheritdoc />
    public IReadOnlyList<CorrelatedEvent> FlushAll() => Count(inner.FlushAll());

    /// <inheritdoc />
    public void MarkSecurityGap(DateTime from, DateTime to) => inner.MarkSecurityGap(from, to);

    private IReadOnlyList<CorrelatedEvent> Count(IReadOnlyList<CorrelatedEvent> events)
    {
        var dropped = inner.DroppedDirectoryTimestampUpdates;
        var delta = dropped - Interlocked.Exchange(ref _reportedDropped, dropped);
        if (delta > 0)
            metrics.DirectoryTimestampDropped(delta);
        var reads = inner.DroppedUnpairedReads;
        var readDelta = reads - Interlocked.Exchange(ref _reportedReads, reads);
        if (readDelta > 0)
            metrics.UnpairedReadsDropped(readDelta);
        if (events.Count == 0)
            return events;
        using var span = AuditTelemetry.Source.StartActivity("correlation.drain");
        span?.SetTag("events", events.Count);
        foreach (var e in events)
            metrics.Correlated(e.AttributionState.ToString());
        return events;
    }
}

/// <summary>Zählt Roh- und logische Ereignisse des Coalescers (Coalescing-Quote).</summary>
public sealed class MeteredCoalescer(IEventCoalescer inner, AuditMetrics metrics) : IEventCoalescer
{
    /// <inheritdoc />
    public int PendingCount => inner.PendingCount;

    /// <inheritdoc />
    public IEnumerable<LogicalFsEvent> Push(RawFsEvent e)
    {
        metrics.RawFsEvents(1);
        return Count(inner.Push(e));
    }

    /// <inheritdoc />
    public IEnumerable<LogicalFsEvent> Flush() => Count(inner.Flush());

    /// <inheritdoc />
    public IEnumerable<LogicalFsEvent> FlushAll() => Count(inner.FlushAll());

    private List<LogicalFsEvent> Count(IEnumerable<LogicalFsEvent> events)
    {
        var list = events.ToList();
        metrics.LogicalFsEvents(list.Count);
        return list;
    }
}

/// <summary>Zählt verarbeitete und bereinigte Einträge des Event-Log-Scrubbers.</summary>
public sealed class MeteredScrubRecorder(IScrubRecorder inner, AuditMetrics metrics) : IScrubRecorder
{
    /// <inheritdoc />
    public async Task RecordAsync(ScrubRunRecord record, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        await inner.RecordAsync(record, ct).ConfigureAwait(false);
        metrics.Scrubbed(record.EventsProcessed, record.EventsScrubbed);
    }
}

/// <summary>Zählt per Abgleich rekonstruierte Ereignisse.</summary>
public sealed class MeteredReconciliationRunRecorder(IReconciliationRunRecorder inner, AuditMetrics metrics) : IReconciliationRunRecorder
{
    /// <inheritdoc />
    public async Task RecordAsync(ReconciliationRunRecord run, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(run);
        await inner.RecordAsync(run, ct).ConfigureAwait(false);
        metrics.ReconciliationDiscrepancies(run.DiscrepanciesFound);
    }
}

/// <summary>Zählt Ledger-Verifikationen je Ergebnis.</summary>
public sealed class MeteredLedgerVerificationStore(ILedgerVerificationStore inner, AuditMetrics metrics) : ILedgerVerificationStore
{
    /// <inheritdoc />
    public async Task RecordAsync(LedgerVerificationResult result, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(result);
        await inner.RecordAsync(result, ct).ConfigureAwait(false);
        metrics.LedgerVerified(result.Succeeded);
    }

    /// <inheritdoc />
    public Task<LedgerVerificationResult?> GetLatestAsync(CancellationToken ct) => inner.GetLatestAsync(ct);

    /// <inheritdoc />
    public Task<LedgerHistoryPage> GetHistoryAsync(int page, int pageSize, CancellationToken ct) => inner.GetHistoryAsync(page, pageSize, ct);
}

/// <summary>
/// Zählt <c>smbaudit.events.captured</c> genau einmal je erfasstem Ereignis, sobald es dauerhaft im Spool liegt und damit an
/// die Pipeline übergeben ist (#58) – Live-, rekonstruierte und synthetische Move-Ereignisse gleichermaßen. Ereignisse
/// außerhalb überwachter Freigaben zählen nicht. Tags: nur Aktion und Attributionszustand, nie Pfade oder Identitäten.
/// </summary>
public sealed class MeteredSpoolObserver(ISpoolObserver? inner, AuditMetrics metrics) : ISpoolObserver
{
    /// <inheritdoc />
    public void OnSpooled(CorrelatedEvent e, PendingAuditEvent spooled)
    {
        ArgumentNullException.ThrowIfNull(e);
        inner?.OnSpooled(e, spooled);
        metrics.EventCaptured(e.Action.ToString(), e.AttributionState.ToString());
    }

    /// <inheritdoc />
    public void OnOutOfScope(CorrelatedEvent e) => inner?.OnOutOfScope(e);
}
