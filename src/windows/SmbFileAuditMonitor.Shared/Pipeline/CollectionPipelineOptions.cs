namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>Konfiguration des Pipeline-Hosts (Spec 3b.4, 3b.7, 7.2).</summary>
public sealed class CollectionPipelineOptions
{
    /// <summary>Kapazität des begrenzten Eingangs-Channels; bei Füllung warten die Quellen (<c>BoundedChannelFullMode.Wait</c>).</summary>
    public int ChannelCapacity { get; init; } = 10_000;

    /// <summary>Takt für Coalescer-Flush und Korrelator-Drain.</summary>
    public int TickIntervalMs { get; init; } = 250;

    /// <summary>Wartezeit des Drain-Laufs, wenn der Spool leer ist oder die Ledger-DB nicht schreibt.</summary>
    public int DrainIntervalMs { get; init; } = 1_000;

    /// <summary>
    /// Gesamtfrist für das geordnete Herunterfahren. Eine Nachlaufzeit für die Engine ist nicht nötig:
    /// Coalescer und Korrelator werden per <c>FlushAll</c> sofort geleert.
    /// </summary>
    public int ShutdownDeadlineMs { get; init; } = 25_000;

    /// <summary>Erste Wartezeit vor dem Neustart einer fehlerhaften Quelle; verdoppelt sich je Fehler.</summary>
    public int SourceRestartInitialBackoffMs { get; init; } = 1_000;

    /// <summary>Obergrenze der Neustart-Wartezeit.</summary>
    public int SourceRestartMaxBackoffMs { get; init; } = 30_000;

    /// <summary>
    /// Server ist für <c>MonitoredServer.EnableFileShareAuditing</c> markiert: 5145-Ereignisse werden gelesen und
    /// ergänzen <c>ClientIpAddress</c> (Spec 3b.4 Punkt 7). Ist der Wert <c>false</c>, wird 5145 gar nicht abgefragt.
    /// </summary>
    public bool EnableFileShareAuditing { get; init; }

    /// <summary>
    /// Berechtigungsänderungen (Event 4670) erfassen (<c>CollectionEngine:WatchPermissionChanges</c>, Standard an). Aus: 4670
    /// wird vor dem Korrelator verworfen, die Dateiänderung erscheint ohne Benutzerzuordnung.
    /// </summary>
    public bool WatchPermissionChanges { get; init; } = true;

    /// <summary>Freigabeübergreifende Verschiebungen als zusätzliches <c>Move</c>-Ereignis erkennen (Spec 3b.10).</summary>
    public bool EnableMoveDetection { get; init; }

    /// <summary>Prüft die Werte.</summary>
    /// <exception cref="ArgumentException">Ungültige Kombination.</exception>
    public void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(ChannelCapacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(TickIntervalMs);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(DrainIntervalMs);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(SourceRestartInitialBackoffMs);
        ArgumentOutOfRangeException.ThrowIfLessThan(SourceRestartMaxBackoffMs, SourceRestartInitialBackoffMs);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(ShutdownDeadlineMs);
    }
}

/// <summary>Momentaufnahme für Heartbeat, Metriken und Alarme (Spec 7.2, 8.2). Enthält keine Identitäten.</summary>
/// <param name="ChannelDepth">Ereignisse im Eingangs-Channel.</param>
/// <param name="Backlog">Korrelierte, noch nicht gespoolte Ereignisse.</param>
/// <param name="SpoolDepth">Offene Spool-Einträge.</param>
/// <param name="IsCapturePaused">Erfassung pausiert (Spool voll oder Pseudonymisierung nicht möglich).</param>
/// <param name="IsSpoolAboveHighWaterMark">Spool über der Hochwassermarke – Alarm.</param>
/// <param name="Captured">Von den Quellen übernommene Rohereignisse.</param>
/// <param name="Spooled">In den Spool geschriebene Ereignisse.</param>
/// <param name="OutOfScope">Ereignisse außerhalb überwachter Freigaben (z. B. <c>C$</c>).</param>
/// <param name="Rejected">Rohereignisse, die die Engine nicht verarbeiten konnte.</param>
/// <param name="SourceFaults">Abstürze von Quellen (jeweils mit Neustart).</param>
/// <param name="DrainFaults">Fehlgeschlagene Drain-Läufe außerhalb des Writers (z. B. Spool-Lesefehler).</param>
/// <param name="OverflowCount">Gemeldete FSW-Überläufe (Metrik <c>WatcherOverflow</c>, Spec 3b.7).</param>
/// <param name="SecurityLogGapCount">Bestätigte Lücken im Security-Log (Metrik <c>SecurityLogGap</c>).</param>
/// <param name="SuspectedGapCount">RecordId-Sprünge ohne bestätigten Verlust (gefilterte Abonnements); ohne Wirkung auf die Zuordnung.</param>
/// <param name="RecoveredEventCount">Per Rescan rekonstruierte Ereignisse.</param>
/// <param name="RescanFaultCount">Fehlgeschlagene Rescans (werden wiederholt).</param>
/// <param name="RescanSkippedCount">Beim Rescan übersprungene, nicht auflistbare Verzeichnisse (kein Delete abgeleitet).</param>
/// <param name="Stalls">Wie oft die Erfassung pausiert wurde.</param>
/// <param name="LastStallReason">Typname der letzten Ausnahme, die zur Pause führte, ggf. mit SQL-Fehlerangaben (keine Meldungstexte).</param>
/// <param name="LastFlushOn">Zeitpunkt des letzten Takts.</param>
public sealed record PipelineStatus(
    int ChannelDepth,
    int Backlog,
    long SpoolDepth,
    bool IsCapturePaused,
    bool IsSpoolAboveHighWaterMark,
    long Captured,
    long Spooled,
    long OutOfScope,
    long Rejected,
    long SourceFaults,
    long DrainFaults,
    long Stalls,
    string? LastStallReason,
    DateTimeOffset? LastFlushOn,
    long OverflowCount = 0,
    long SecurityLogGapCount = 0,
    long SuspectedGapCount = 0,
    long RecoveredEventCount = 0,
    long RescanFaultCount = 0,
    long RescanSkippedCount = 0);

/// <summary>Ergebnis des Herunterfahrens.</summary>
/// <param name="CompletedWithinDeadline">Channel, Engine und Spool wurden vor Ablauf der Frist geleert.</param>
/// <param name="ChannelRemaining">Bei Fristablauf noch im Channel befindliche Ereignisse.</param>
/// <param name="BacklogRemaining">Bei Fristablauf noch nicht gespoolte Ereignisse.</param>
/// <param name="SpoolRemaining">Im Spool verbliebene Einträge; werden beim nächsten Start zuerst geschrieben.</param>
/// <param name="EngineRemaining">Nur im Speicher verbliebene Ereignisse in Coalescer und Korrelator (nach Flush 0).</param>
public sealed record PipelineShutdownReport(
    bool CompletedWithinDeadline,
    int ChannelRemaining,
    int BacklogRemaining,
    long SpoolRemaining,
    int EngineRemaining);
