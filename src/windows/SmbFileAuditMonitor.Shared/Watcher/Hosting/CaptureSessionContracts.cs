using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Scrubbing;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>Eingaben einer Erfassungssitzung: Server, Freigaben und (ggf. wegen Uhrabweichung erweiterte) Korrelation.</summary>
/// <param name="MonitoredServerId">Id aus der Registrierung.</param>
/// <param name="MachineName">Maschinenname für EventKey und Herkunft.</param>
/// <param name="Shares">Aufgelöste Freigaben des Servers.</param>
/// <param name="Correlator">Korrelationsparameter.</param>
public sealed record CaptureSessionContext(int MonitoredServerId, string MachineName, ShareConfiguration Shares, CorrelatorOptions Correlator);

/// <summary>
/// Eine laufende Erfassung (Pipeline, Quellen, Recovery, Reconciliation, Coverage, Journal, Scrubber) für eine feste
/// Freigabenkonfiguration. Die Reihenfolge der Aufrufe bestimmt <see cref="WatcherHost"/>.
/// </summary>
public interface ICaptureSession : IAsyncDisposable
{
    /// <summary>Startet Quellen und Pipeline; endet nach Abbruch mit geordnetem Herunterfahren (Frist).</summary>
    Task<PipelineShutdownReport> RunAsync(CancellationToken stoppingToken);

    /// <summary>Wartet, bis alle Live-Abonnements (FileSystemWatcher je Freigabe und Security-Log) stehen.</summary>
    Task WhenLiveAsync(CancellationToken ct);

    /// <summary>Zustand der Pipeline (ohne Identitäten).</summary>
    PipelineStatus GetStatus();

    /// <summary>Erfasst den Ausgangszustand der Freigabe für Rescans nach FSW-Überlauf (Spec 3b.7).</summary>
    void Baseline(MonitoredShareConfig share, CancellationToken ct);

    /// <summary>Schließt die Lücke seit dem letzten Lauf (Spec 3b.6); <c>true</c>, wenn der Lauf vollständig war.</summary>
    Task<bool> ReconcileAsync(MonitoredShareConfig share, CancellationToken ct);

    /// <summary>
    /// Übergibt nach der Reconciliation an die Live-Erfassung: Coverage-Festhaltung beginnt (<c>Arm()</c>), fortgeschrieben
    /// wird nur für die vollständig abgeglichenen Freigaben.
    /// </summary>
    void ArmCoverage(IReadOnlyCollection<int> coveredShareIds);

    /// <summary>Meldet die Gesundheit der Pipeline an die Coverage-Führung.</summary>
    void ReportPipelineHealth(bool healthy);

    /// <summary>Schreibt den stabilen Coverage-Stand fort.</summary>
    Task FlushCoverageAsync(CancellationToken ct);

    /// <summary>Schreibt gepufferte Scrub-Journal-Einträge.</summary>
    Task FlushJournalAsync(CancellationToken ct);

    /// <summary>Ein Scrub-Lauf über das lokale Security-Log.</summary>
    Task<ScrubResult> ScrubAsync(ScrubTrigger trigger, CancellationToken ct);
}

/// <summary>Erzeugt Erfassungssitzungen (unter Windows mit den echten Adaptern, in Tests mit Fakes).</summary>
public interface ICaptureSessionFactory
{
    /// <summary>Erzeugt eine noch nicht gestartete Sitzung.</summary>
    ICaptureSession Create(CaptureSessionContext context);
}

/// <summary>Zeitparameter des Dienst-Hosts.</summary>
public sealed class WatcherHostOptions
{
    /// <summary>Heartbeat-Intervall (Spec: <c>HeartbeatIntervalSeconds</c>, Standard 30 s).</summary>
    public TimeSpan HeartbeatInterval { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Takt für Gesundheitsmeldung, Coverage- und Journal-Fortschreibung.</summary>
    public TimeSpan MaintenanceInterval { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Abstand geplanter Scrub-Läufe (Spec: <c>ScrubIntervalMinutes</c>, Standard 10 min).</summary>
    public TimeSpan ScrubInterval { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>Erste Wartezeit bei nicht erreichbarem SQL Server (Spec: 1 s, verdoppelt).</summary>
    public TimeSpan SqlRetryInitialDelay { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Längste Wartezeit bei nicht erreichbarem SQL Server (Spec: 30 s).</summary>
    public TimeSpan SqlRetryMaxDelay { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Frist je Aufräumschritt nach dem Leeren der Pipeline (SACL-Prüfung, Journal, Coverage, Heartbeat), damit der Stopp
    /// nicht bis zum Ablauf der Host-Frist hängt (#56). Nicht bestätigte Journal-Lücken bleiben offen (fail-closed).
    /// </summary>
    public TimeSpan ShutdownStepTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>Prüft die Werte.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Nicht positive Zeitspanne.</exception>
    public void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(HeartbeatInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(MaintenanceInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ScrubInterval, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(SqlRetryInitialDelay, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(SqlRetryMaxDelay, SqlRetryInitialDelay);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ShutdownStepTimeout, TimeSpan.Zero);
    }
}

/// <summary>Zustand des Dienst-Hosts.</summary>
public enum WatcherHostState
{
    /// <summary>Start, noch nicht registriert.</summary>
    Starting,

    /// <summary>Server in der DB deaktiviert: nur Heartbeat, keine Erfassung.</summary>
    Disabled,

    /// <summary>Erfassung gestartet, Abgleich der Ausfallzeit läuft.</summary>
    Reconciling,

    /// <summary>Live-Erfassung aktiv.</summary>
    Running,

    /// <summary>Geordnetes Herunterfahren.</summary>
    Stopping,

    /// <summary>Beendet.</summary>
    Stopped,
}

/// <summary>Gesundheits- und Statusausgabe für Heartbeat und Log (keine Identitäten, keine Pfade).</summary>
/// <param name="State">Zustand.</param>
/// <param name="MonitoredServerId">Server-Id, sobald registriert.</param>
/// <param name="MonitoredShares">Anzahl überwachter Freigaben der laufenden Sitzung.</param>
/// <param name="FailedReconciliations">Freigaben, deren letzter Abgleich unvollständig war.</param>
/// <param name="LastHeartbeatOn">Letzter erfolgreicher Heartbeat (UTC).</param>
/// <param name="LastScrubOn">Letzter abgeschlossener Scrub-Lauf (UTC).</param>
/// <param name="Pipeline">Zustand der Pipeline, falls eine Sitzung läuft.</param>
public sealed record WatcherHealth(
    WatcherHostState State,
    int? MonitoredServerId,
    int MonitoredShares,
    int FailedReconciliations,
    DateTime? LastHeartbeatOn,
    DateTime? LastScrubOn,
    PipelineStatus? Pipeline);
