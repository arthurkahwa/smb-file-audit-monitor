using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace SmbFileAuditMonitor.Shared.Telemetry;

/// <summary>Quelle der OpenTelemetry-Traces (Spec 8.3): Erfassung → Korrelation → Spool → SQL-Insert → Benachrichtigung.</summary>
public static class AuditTelemetry
{
    /// <summary>Name der <see cref="ActivitySource"/>.</summary>
    public const string SourceName = "SmbFileAuditMonitor";

    /// <summary>Gemeinsame Quelle aller Spans.</summary>
    public static readonly ActivitySource Source = new(SourceName);
}

/// <summary>
/// Metriken aus Spec Component 8.2. Tags enthalten nie Pfade, Benutzer oder SIDs – nur Aufzählungswerte.
/// Abgeleitete Kennzahlen: Korrelations-Trefferquote und „% NoSubject“ aus <c>smbaudit.correlation.events</c>
/// je <c>attribution_state</c>, Coalescing-Quote aus <c>smbaudit.fs.logical_events</c> / <c>smbaudit.fs.raw_events</c>.
/// API-Latenz und -Fehlerquote liefert der ASP.NET-Core-Meter <c>Microsoft.AspNetCore.Hosting</c>.
/// </summary>
public sealed class AuditMetrics : IDisposable
{
    /// <summary>Name des Meters (für <c>AddMeter</c>).</summary>
    public const string MeterName = "SmbFileAuditMonitor";

    private readonly Counter<long> _captured;
    private readonly Counter<long> _raw;
    private readonly Counter<long> _logical;
    private readonly Counter<long> _correlated;
    private readonly Counter<long> _directoryTimestampDropped;
    private readonly Counter<long> _unpairedReadsDropped;
    private readonly Histogram<double> _sqlDuration;
    private readonly Histogram<int> _batchSize;
    private readonly Counter<long> _deadLetters;
    private readonly Counter<long> _ledger;
    private readonly UpDownCounter<long> _connections;
    private readonly Counter<long> _scrub;
    private readonly Counter<long> _discrepancies;
    private Func<long>? _channelDepth;
    private Func<long>? _spoolDepth;
    private Func<long>? _deadLetterBacklog;

    /// <summary>Erzeugt den Meter über <paramref name="factory"/> (DI) oder eigenständig.</summary>
    public AuditMetrics(IMeterFactory? factory = null)
    {
        Meter = factory?.Create(MeterName) ?? new Meter(MeterName);
        _captured = Meter.CreateCounter<long>("smbaudit.events.captured", "{event}", "Erfasste und an die Pipeline übergebene (gespoolte) Ereignisse je Aktion und AttributionState");
        _raw = Meter.CreateCounter<long>("smbaudit.fs.raw_events", "{event}", "FileSystemWatcher-Ereignisse vor dem Coalescing");
        _logical = Meter.CreateCounter<long>("smbaudit.fs.logical_events", "{event}", "Logische Ereignisse nach dem Coalescing");
        _correlated = Meter.CreateCounter<long>("smbaudit.correlation.events", "{event}", "Korrelierte Ereignisse je AttributionState");
        _directoryTimestampDropped = Meter.CreateCounter<long>("smbaudit.correlation.directory_timestamp_dropped", "{event}",
            "Verworfene Änderungszeit-Meldungen auf Ordnern ohne Attribut-/ACL-Nachweis (#50)");
        _unpairedReadsDropped = Meter.CreateCounter<long>("smbaudit.correlation.unpaired_reads_dropped", "{event}",
            "Verworfene ungepaarte Lese-Ereignisse: Auflisten von Ordnern, Lesen ohne Lese-Überwachung (#57)");
        Meter.CreateObservableGauge("smbaudit.pipeline.channel.depth", ObserveChannel, "{event}", "Füllstand des Erfassungskanals");
        Meter.CreateObservableGauge("smbaudit.spool.depth", ObserveSpool, "{event}", "Einträge im durablen Spool");
        _sqlDuration = Meter.CreateHistogram<double>("smbaudit.sql.write.duration", "ms", "Dauer eines Ledger-Batch-Inserts");
        _batchSize = Meter.CreateHistogram<int>("smbaudit.sql.batch.size", "{event}", "Größe erfolgreich geschriebener Ledger-Batches");
        _deadLetters = Meter.CreateCounter<long>("smbaudit.deadletter.events", "{event}", "Dead-Letter: geschrieben, erneut eingespielt, verworfen");
        _ledger = Meter.CreateCounter<long>("smbaudit.ledger.verifications", "{run}", "Ledger-Verifikationen je Ergebnis");
        _connections = Meter.CreateUpDownCounter<long>("smbaudit.signalr.connections", "{connection}", "Offene SignalR-Verbindungen");
        _scrub = Meter.CreateCounter<long>("smbaudit.scrub.events", "{event}", "Event-Log-Scrubber: verarbeitet/bereinigt");
        _discrepancies = Meter.CreateCounter<long>("smbaudit.reconciliation.discrepancies", "{event}", "Per Abgleich rekonstruierte Ereignisse");
        Meter.CreateObservableGauge("smbaudit.deadletter.pending", ObserveDeadLetterBacklogValue, "{event}",
            "Offene Dead-Letter (Status Pending) in der Ledger-Datenbank");
    }

    /// <summary>Der zugrunde liegende Meter.</summary>
    public Meter Meter { get; }

    /// <summary>Quellen der beobachteten Füllstände (Kanal, Spool).</summary>
    public void ObserveDepths(Func<long> channelDepth, Func<long> spoolDepth)
    {
        _channelDepth = channelDepth ?? throw new ArgumentNullException(nameof(channelDepth));
        _spoolDepth = spoolDepth ?? throw new ArgumentNullException(nameof(spoolDepth));
    }

    /// <summary>Quelle des Bestands offener Dead-Letter (Web-App, aus der Datenbank zwischengespeichert); negativ = unbekannt, kein Messwert.</summary>
    public void ObserveDeadLetterBacklog(Func<long> pending) =>
        _deadLetterBacklog = pending ?? throw new ArgumentNullException(nameof(pending));

    /// <summary>Ein erfasstes, an die Pipeline übergebenes Ereignis (#58); Tags nur Aktion und Attributionszustand.</summary>
    public void EventCaptured(string action, string attributionState) => _captured.Add(1,
        new KeyValuePair<string, object?>("action", action),
        new KeyValuePair<string, object?>("attribution_state", attributionState));

    /// <summary>FileSystemWatcher-Ereignisse vor dem Coalescing.</summary>
    public void RawFsEvents(long count) => _raw.Add(count);

    /// <summary>Logische Ereignisse nach dem Coalescing.</summary>
    public void LogicalFsEvents(long count)
    {
        if (count > 0)
            _logical.Add(count);
    }

    /// <summary>Verworfene Änderungszeit-Meldungen auf Ordnern (#50).</summary>
    public void DirectoryTimestampDropped(long count) => _directoryTimestampDropped.Add(count);

    /// <summary>Verworfene ungepaarte Lese-Ereignisse (#57).</summary>
    public void UnpairedReadsDropped(long count) => _unpairedReadsDropped.Add(count);

    /// <summary>Ein korreliertes Ereignis.</summary>
    public void Correlated(string attributionState) => _correlated.Add(1, new KeyValuePair<string, object?>("attribution_state", attributionState));

    /// <summary>Ein Ledger-Batch-Insert; die Größe zählt nur bei Erfolg.</summary>
    public void SqlWrite(TimeSpan duration, int? batchSize)
    {
        _sqlDuration.Record(duration.TotalMilliseconds, new KeyValuePair<string, object?>("outcome", batchSize is null ? "error" : "ok"));
        if (batchSize is { } size)
            _batchSize.Record(size);
    }

    /// <summary>Dead-Letter-Ereignis (<c>written</c>, <c>replayed</c>, <c>discarded</c>, …).</summary>
    public void DeadLetter(string outcome) => _deadLetters.Add(1, new KeyValuePair<string, object?>("outcome", outcome));

    /// <summary>Ergebnis einer Ledger-Verifikation.</summary>
    public void LedgerVerified(bool succeeded) => _ledger.Add(1, new KeyValuePair<string, object?>("result", succeeded ? "pass" : "fail"));

    /// <summary>SignalR-Verbindung geöffnet.</summary>
    public void SignalRConnected() => _connections.Add(1);

    /// <summary>SignalR-Verbindung geschlossen.</summary>
    public void SignalRDisconnected() => _connections.Add(-1);

    /// <summary>Lauf des Event-Log-Scrubbers.</summary>
    public void Scrubbed(int processed, int scrubbed)
    {
        _scrub.Add(processed, new KeyValuePair<string, object?>("kind", "processed"));
        _scrub.Add(scrubbed, new KeyValuePair<string, object?>("kind", "scrubbed"));
    }

    /// <summary>Per Abgleich rekonstruierte Ereignisse.</summary>
    public void ReconciliationDiscrepancies(int count) => _discrepancies.Add(count);

    /// <inheritdoc />
    public void Dispose() => Meter.Dispose();

    private IEnumerable<Measurement<long>> ObserveDeadLetterBacklogValue() =>
        _deadLetterBacklog is { } f && f() is var v and >= 0 ? [new Measurement<long>(v)] : [];

    private IEnumerable<Measurement<long>> ObserveChannel() =>
        _channelDepth is { } f ? [new Measurement<long>(f())] : [];

    private IEnumerable<Measurement<long>> ObserveSpool() =>
        _spoolDepth is { } f ? [new Measurement<long>(f())] : [];
}
