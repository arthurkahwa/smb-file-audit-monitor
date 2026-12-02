using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;

namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>
/// Quelle für FileSystemWatcher-Rohereignisse (unter Windows ein Adapter über <c>FileSystemWatcher</c>, #18).
/// Die Pipeline ruft <see cref="ReadAsync"/> nach einem Fehler erneut auf (überwachter Neustart).
/// </summary>
public interface IRawFsEventSource
{
    /// <summary>Liefert Ereignisse, bis <paramref name="ct"/> abgebrochen wird oder die Quelle endet.</summary>
    /// <remarks>Die Pipeline holt das nächste Ereignis erst ab, wenn Platz im Channel ist (Backpressure).</remarks>
    IAsyncEnumerable<RawFsEvent> ReadAsync(CancellationToken ct);
}

/// <summary>
/// Quelle für Security-Log-Ereignisse 4656/4660/4663/4670 (unter Windows ein <c>EventLogWatcher</c>-Adapter, #18).
/// </summary>
public interface ISecurityEventSource
{
    /// <summary>Liefert Ereignisse, bis <paramref name="ct"/> abgebrochen wird oder die Quelle endet.</summary>
    IAsyncEnumerable<SecurityAuditEvent> ReadAsync(CancellationToken ct);
}

/// <summary>
/// Quelle für 5145-Ereignisse (detaillierte Dateifreigabe-Prüfung) zur optionalen Client-IP-Anreicherung
/// (Spec 3b.4 Punkt 7). Wird nur gelesen, wenn <see cref="CollectionPipelineOptions.EnableFileShareAuditing"/> gesetzt ist.
/// </summary>
public interface IShareAccessEventSource
{
    /// <summary>Liefert Ereignisse, bis <paramref name="ct"/> abgebrochen wird oder die Quelle endet.</summary>
    IAsyncEnumerable<ShareAccessParsed> ReadAsync(CancellationToken ct);
}

/// <summary>
/// Beobachtet den Ausgang jedes korrelierten Ereignisses am Spool (Erzeuger des Scrub-Journals, #25/#42).
/// Wird im Takt der Pipeline synchron aufgerufen und muss schnell und nicht blockierend sein; darf nicht werfen.
/// </summary>
public interface ISpoolObserver
{
    /// <summary>Das Ereignis liegt dauerhaft im Spool (erst nach erfolgreichem <c>EnqueueAsync</c>).</summary>
    void OnSpooled(CorrelatedEvent e, PendingAuditEvent spooled);

    /// <summary>Das Ereignis liegt außerhalb überwachter Freigaben (z. B. <c>C$</c>) und wird nicht gespoolt.</summary>
    void OnOutOfScope(CorrelatedEvent e);
}

/// <summary>Reicht den Spool-Ausgang an mehrere Beobachter weiter.</summary>
public sealed class SpoolObserverFanOut(params ISpoolObserver[] observers) : ISpoolObserver
{
    /// <inheritdoc />
    public void OnSpooled(CorrelatedEvent e, PendingAuditEvent spooled)
    {
        foreach (var observer in observers)
            observer.OnSpooled(e, spooled);
    }

    /// <inheritdoc />
    public void OnOutOfScope(CorrelatedEvent e)
    {
        foreach (var observer in observers)
            observer.OnOutOfScope(e);
    }
}
