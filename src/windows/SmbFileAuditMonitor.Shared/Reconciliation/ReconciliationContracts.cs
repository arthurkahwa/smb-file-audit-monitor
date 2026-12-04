using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Models;

namespace SmbFileAuditMonitor.Shared.Reconciliation;

/// <summary>Lokaler, dauerhafter Speicher der Baseline-Manifeste (eingebettet, Spec 3b.6).</summary>
public interface IBaselineStore
{
    /// <summary>Lädt das Manifest; <c>null</c>, wenn die Freigabe noch keines hat.</summary>
    /// <exception cref="InvalidDataException">Mehr als <paramref name="maxEntries"/> Einträge (kein stilles Abschneiden).</exception>
    Task<BaselineManifest?> LoadAsync(int shareId, int maxEntries, CancellationToken ct);

    /// <summary>Ersetzt das Manifest der Freigabe atomar (ganz oder gar nicht).</summary>
    Task ReplaceAsync(int shareId, BaselineManifest manifest, CancellationToken ct);

    /// <summary>
    /// Führt ein vorhandenes Manifest atomar fort (#63): <paramref name="removed"/> (kanonische Pfade) entfällt samt
    /// allem darunter, <paramref name="upserts"/> wird eingefügt bzw. ersetzt. Ohne Manifest geschieht nichts.
    /// </summary>
    Task ApplyAsync(int shareId, IReadOnlyList<BaselineEntry> upserts, IReadOnlyList<string> removed, CancellationToken ct);
}

/// <summary>Lokaler, dauerhafter Speicher des Coverage-Watermarks je Freigabe (Spec 3b.6).</summary>
public interface ICoverageStore
{
    /// <summary>Aktuelle Abdeckung; <c>null</c>, wenn noch nie erfasst.</summary>
    Task<ShareCoverage?> GetAsync(int shareId, CancellationToken ct);

    /// <summary>Schreibt den Stand der Live-Überwachung fort; nie rückwärts (monoton in der RecordId).</summary>
    Task AdvanceMonitoredAsync(int shareId, long recordId, DateTime monitoredOn, CancellationToken ct);

    /// <summary>Hält einen erfolgreichen Abgleich fest und setzt den Watermark absolut (auch rückwärts nach Log-Reset).</summary>
    /// <param name="lastSeenRecordId"><c>null</c> lässt den bisherigen Wert unverändert.</param>
    Task RecordReconciledAsync(int shareId, long? lastSeenRecordId, DateTime reconciledOn,
        DateTime reconstructedThroughOn, long knownLostRecords, CancellationToken ct);
}

/// <summary>
/// Liest das Security-Log rückwärts ab dem Watermark (Spec 3b.6). Unter Windows ein <c>EventLogReader</c>-Adapter,
/// sonst ein Fake. Gelesen werden nur Dateisystemereignisse (4656/4660/4663/4670), keine 5145.
/// </summary>
public interface ISecurityLogBackfillSource
{
    /// <summary>Älteste und neueste RecordId des Logs; <c>null</c> bei leerem Log. Wirft, wenn das Log nicht lesbar ist.</summary>
    Task<SecurityLogExtent?> GetExtentAsync(CancellationToken ct);

    /// <summary>
    /// Liefert die Dateisystemereignisse mit <c>afterRecordId &lt; RecordId &lt;= upToRecordId</c>, neueste zuerst.
    /// Die Abnahme ist lazy, der Aufrufer darf früh abbrechen.
    /// </summary>
    IAsyncEnumerable<FileAccessParsed> ReadBackwardsAsync(long afterRecordId, long upToRecordId, CancellationToken ct);
}

/// <summary>
/// Nimmt rekonstruierte Ereignisse entgegen (unter <see cref="Pipeline.CollectionPipeline"/> in den Spool).
/// Wartet bei Rückstau (Backpressure); verwirft nie.
/// </summary>
public interface IReconciledEventSink
{
    /// <summary>Übergibt ein rekonstruiertes Ereignis (<see cref="AttributionState.Reconciled"/>).</summary>
    ValueTask WriteAsync(CorrelatedEvent e, CancellationToken ct);

    /// <summary>
    /// Übergibt eine Baumänderung ohne Zuordnung an die Live-Korrelation (#64): Security-Einträge kurz vor dem
    /// Dienststart werden verzögert ins Log geschrieben und vom Live-Abonnement geliefert; dort paaren sie sich mit
    /// der Änderung, statt neben einer Reconciled-Zeile ohne Benutzer als zweite Zeile zu erscheinen.
    /// </summary>
    ValueTask DeferAsync(LogicalFsEvent e, CancellationToken ct);
}

/// <summary>
/// Beginn des Live-Abonnements (#64): <paramref name="RecordId"/> ist das Logende unmittelbar nach dem Aktivieren,
/// <paramref name="StartedOn"/> der Zeitpunkt. Das Abonnement liefert jeden Eintrag mit größerer RecordId, auch wenn
/// dessen Ereigniszeit davor liegt (Audit-Einträge werden verzögert geschrieben).
/// </summary>
public sealed record LiveBoundary(long RecordId, DateTime StartedOn);

/// <summary>Liefert den <see cref="LiveBoundary"/> der laufenden Sitzung; <c>null</c>, solange unbekannt.</summary>
public interface ILiveBoundarySource
{
    /// <summary>Beginn des Live-Abonnements oder <c>null</c>.</summary>
    LiveBoundary? Current { get; }
}

/// <summary>Protokolliert jeden Lauf in <c>dbo.ReconciliationScanRecords</c> (über eine Prozedur mit Minimalrechten).</summary>
public interface IReconciliationRunRecorder
{
    /// <summary>Schreibt den Satz; wirft bei Fehlern.</summary>
    Task RecordAsync(ReconciliationRunRecord run, CancellationToken ct);
}

/// <summary>Hasht Dateiinhalt für das Manifest.</summary>
public interface IFileHasher
{
    /// <summary>
    /// SHA-256 (hex, klein) oder <c>null</c>, wenn die Datei nicht lesbar ist, keine reguläre Datei ist oder nach dem
    /// Auflisten über <paramref name="length"/> hinaus gewachsen ist. Wirft nur bei Abbruch.
    /// </summary>
    string? Hash(string path, long length, CancellationToken ct);
}

/// <summary>Abgleich nach einer Lücke und Abdeckungsabfrage (Spec 3b.6, 3b.13).</summary>
public interface IReconciliationScanner
{
    /// <summary>
    /// Schließt die Lücke einer Freigabe (Typ <see cref="ReconciliationScanType.GapFill"/>) und liefert die Zahl der
    /// übergebenen Ereignisse. Voraussetzung: Die Live-Überwachung ist bereits aktiv, damit zwischen Abgleich und
    /// Live-Beginn keine Lücke bleibt.
    /// </summary>
    /// <param name="share">Freigabe; muss aktiviert und aufgelöst sein.</param>
    /// <param name="fromUtc">Untergrenze für nachgespielte Ereignisse.</param>
    Task<int> ReconcileAsync(MonitoredShare share, DateTime fromUtc, CancellationToken ct);

    /// <summary>Abdeckung der Freigabe (Watermark, letzter Abgleich); <c>null</c>, wenn noch keine erfasst ist.</summary>
    Task<ShareCoverage?> GetCoverageAsync(int shareId, CancellationToken ct);
}
