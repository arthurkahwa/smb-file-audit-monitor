using Microsoft.Extensions.Configuration;
using SmbFileAuditMonitor.Shared.Auditing;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Settings;

namespace SmbFileAuditMonitor.Shared.Watcher.Hosting;

/// <summary>
/// Nicht geheime Konfiguration des Watcher-Dienstes (<c>appsettings.json</c>, #42). Abschnitts- und Schlüsselnamen
/// entsprechen der Spec bzw. dem Einstellungskatalog der Web-App (<c>CollectionEngine:*</c>, <c>EventLogScrubSettings:*</c>),
/// damit sie später aus <c>dbo.AppSettings</c> überschrieben werden können (#43). Geheimnisse (SQL-Passwort,
/// HMAC-/Identitätsschlüssel) kommen ausschließlich aus dem Secret-Store; Domänen-, Host- und SID-Werte stehen nur in der
/// umgebungsspezifischen Konfiguration, nie im Code.
/// </summary>
public sealed class WatcherServiceSettings
{
    /// <summary>Abschnitt <c>ServerIdentity</c>.</summary>
    public ServerIdentitySettings ServerIdentity { get; set; } = new();

    /// <summary>Abschnitt <c>CollectionEngine</c>.</summary>
    public CollectionEngineSettings CollectionEngine { get; set; } = new();

    /// <summary>Abschnitt <c>EventLogScrubSettings</c>.</summary>
    public EventLogScrubSettings EventLogScrubSettings { get; set; } = new();

    /// <summary>Abschnitt <c>WatcherSettings</c> (Betrieb des Dienstes).</summary>
    public WatcherRuntimeSettings WatcherSettings { get; set; } = new();

    /// <summary>Abschnitt <c>Paths</c>.</summary>
    public WatcherPathSettings Paths { get; set; } = new();

    /// <summary>
    /// Bindet die Konfiguration und überlagert sie mit den gespeicherten Einstellungen der Einstellungsseite (#43). Der
    /// Stand enthält nur geprüfte Katalogschlüssel (<c>CollectionEngine:*</c>, <c>EventLogScrubSettings:*</c>); Pfade,
    /// Verbindung und Geheimnisse kommen damit nie aus der Datenbank.
    /// </summary>
    /// <param name="configuration">Konfiguration (<c>appsettings.json</c>, Umgebung).</param>
    /// <param name="stored">Gespeicherte Einstellungen; <c>null</c> = nur Konfiguration.</param>
    public static WatcherServiceSettings Load(IConfiguration configuration, StoredSettingsSnapshot? stored)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var settings = configuration.Get<WatcherServiceSettings>() ?? new WatcherServiceSettings();
        stored?.ApplyTo(settings);
        return settings;
    }

    /// <summary>Reserve über die Pipeline-Frist hinaus für Journal, Coverage und Freigabe der Sitzung.</summary>
    public static readonly TimeSpan ShutdownReserve = TimeSpan.FromSeconds(15);

    /// <summary>Durabler Spool.</summary>
    public string SpoolPath => DataFile("spool.db");

    /// <summary>Scrub-Journal.</summary>
    public string ScrubJournalPath => DataFile("scrub-journal.db");

    /// <summary>Verschlüsselter Puffer ausstehender Identitäten.</summary>
    public string PendingIdentityPath => DataFile("pending-identities.db");

    /// <summary>Baseline-Manifeste und Coverage.</summary>
    public string ReconciliationPath => DataFile("reconciliation.db");

    /// <summary>Protokollverzeichnis; ohne (oder mit leerem) <c>Paths:LogDirectory</c> <c>logs</c> im Datenverzeichnis.</summary>
    public string LogDirectoryPath => string.IsNullOrWhiteSpace(Paths.LogDirectory) ? DataFile("logs") : Paths.LogDirectory.Trim();

    /// <summary>Lokal persistierte InstanceId.</summary>
    public string InstanceIdPath => DataFile("instance.id");

    /// <summary>Frist des Generic Host beim Herunterfahren: Pipeline-Frist plus <see cref="ShutdownReserve"/>.</summary>
    public TimeSpan HostShutdownTimeout => TimeSpan.FromSeconds(WatcherSettings.ShutdownDeadlineSeconds) + ShutdownReserve;

    /// <summary>Prüft die Werte.</summary>
    /// <exception cref="InvalidOperationException">Fehlende oder ungültige Werte (alle Mängel in einer Meldung).</exception>
    public void Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(Paths.DataDirectory))
            errors.Add("Paths:DataDirectory fehlt.");
        else if (!IsAbsolute(Paths.DataDirectory))
            errors.Add("Paths:DataDirectory muss ein absoluter Pfad sein.");
        if (!string.IsNullOrWhiteSpace(Paths.LogDirectory) && !IsAbsolute(Paths.LogDirectory.Trim()))
            errors.Add("Paths:LogDirectory muss ein absoluter Pfad sein.");
        Positive(errors, "ServerIdentity:HeartbeatIntervalSeconds", ServerIdentity.HeartbeatIntervalSeconds);
        Positive(errors, "CollectionEngine:CoalesceWindowMs", CollectionEngine.CoalesceWindowMs);
        Positive(errors, "CollectionEngine:CorrelationWindowMs", CollectionEngine.CorrelationWindowMs);
        Positive(errors, "CollectionEngine:CorrelationGraceMs", CollectionEngine.CorrelationGraceMs);
        Positive(errors, "CollectionEngine:SaclCheckIntervalMinutes", CollectionEngine.SaclCheckIntervalMinutes);
        if (CollectionEngine.MaxClockSkewMs < 0)
            errors.Add("CollectionEngine:MaxClockSkewMs darf nicht negativ sein.");
        Positive(errors, "EventLogScrubSettings:ScrubIntervalMinutes", EventLogScrubSettings.ScrubIntervalMinutes);
        if (EventLogScrubSettings.ScrubBatchSize is < 1 or > 1000)
            errors.Add("EventLogScrubSettings:ScrubBatchSize muss zwischen 1 und 1000 liegen.");
        if (EventLogScrubSettings.RetainRecentMinutes is < 0)
            errors.Add("EventLogScrubSettings:RetainRecentMinutes darf nicht negativ sein.");
        if (EventLogScrubSettings.EnableClear && string.IsNullOrWhiteSpace(EventLogScrubSettings.ArchiveDirectory))
            errors.Add("EventLogScrubSettings:ArchiveDirectory ist Pflicht, wenn EnableClear gesetzt ist.");
        Positive(errors, "WatcherSettings:MaintenanceIntervalSeconds", WatcherSettings.MaintenanceIntervalSeconds);
        Positive(errors, "WatcherSettings:ShutdownDeadlineSeconds", WatcherSettings.ShutdownDeadlineSeconds);
        Positive(errors, "WatcherSettings:SpoolMaxSizeMb", WatcherSettings.SpoolMaxSizeMb);
        if (errors.Count > 0)
            throw new InvalidOperationException("Ungültige Watcher-Konfiguration: " + string.Join(" ", errors));
    }

    /// <summary>Zeitparameter des Hosts.</summary>
    public WatcherHostOptions ToHostOptions() => new()
    {
        HeartbeatInterval = TimeSpan.FromSeconds(ServerIdentity.HeartbeatIntervalSeconds),
        MaintenanceInterval = TimeSpan.FromSeconds(WatcherSettings.MaintenanceIntervalSeconds),
        ScrubInterval = TimeSpan.FromMinutes(EventLogScrubSettings.ScrubIntervalMinutes),
    };

    /// <summary>
    /// Korrelationsfenster. Die Nachlaufzeit reicht mindestens über Coalescing- und Korrelationsfenster: Der Coalescer
    /// hält FSW-Ereignisse bis zu einem Fenster zurück; verfiele das passende Security-Ereignis vorher, entstünde neben
    /// der FSW-Zeile eine zusätzliche NoFsEvent-Zeile (#64). Jeder Katalogwert bleibt damit für sich gültig.
    /// </summary>
    public CorrelatorOptions ToCorrelatorOptions() =>
        new(CollectionEngine.CorrelationWindowMs, Math.Max(CollectionEngine.CorrelationGraceMs,
            CollectionEngine.CoalesceWindowMs + CollectionEngine.CorrelationWindowMs));

    /// <summary>Coalescing.</summary>
    public CoalescerOptions ToCoalescerOptions() => new() { CoalesceWindowMs = CollectionEngine.CoalesceWindowMs };

    /// <summary>Uhrabweichung.</summary>
    public ClockSkewOptions ToClockSkewOptions() => new(CollectionEngine.MaxClockSkewMs);

    /// <summary>SACL-/Policy-Prüfung.</summary>
    public AuditConfigCheckOptions ToAuditConfigCheckOptions() =>
        new(CollectionEngine.SaclCheckIntervalMinutes, AutoRepairSacl: CollectionEngine.AutoRepairSacl);

    /// <summary>Pipeline.</summary>
    public CollectionPipelineOptions ToPipelineOptions() => new()
    {
        ShutdownDeadlineMs = WatcherSettings.ShutdownDeadlineSeconds * 1000,
        EnableFileShareAuditing = CollectionEngine.EnableFileShareAuditing,
        WatchPermissionChanges = CollectionEngine.WatchPermissionChanges,
    };

    /// <summary>Reconciliation.</summary>
    public ReconciliationOptions ToReconciliationOptions() => new()
    {
        EnableBaselineScan = CollectionEngine.EnableBaselineScan,
        EnableDowntimeReconciliation = CollectionEngine.EnableDowntimeReconciliation,
    };

    /// <summary>Scrubber; ohne <c>RetainRecentMinutes</c> gilt die Sicherheitsmarge aus <see cref="ScrubOptions"/>.</summary>
    public ScrubOptions ToScrubOptions()
    {
        var options = new ScrubOptions
        {
            Enabled = EventLogScrubSettings.EnableAutoScrub,
            ClearEnabled = EventLogScrubSettings.EnableClear,
            ArchiveDirectory = EventLogScrubSettings.ArchiveDirectory,
            BatchSize = EventLogScrubSettings.ScrubBatchSize,
        };
        if (EventLogScrubSettings.RetainRecentMinutes is { } minutes)
            options.SafetyMargin = TimeSpan.FromMinutes(minutes);
        return options;
    }

    private string DataFile(string name) =>
        Path.Combine(Paths.DataDirectory ?? throw new InvalidOperationException("Paths:DataDirectory fehlt."), name);

    /// <summary>Absolut unter der laufenden Plattform oder als Windows-Laufwerkspfad (<c>C:\…</c>, Konfiguration für den Zielserver).</summary>
    private static bool IsAbsolute(string path) =>
        Path.IsPathFullyQualified(path)
        || (path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\');

    private static void Positive(List<string> errors, string key, int value)
    {
        if (value <= 0)
            errors.Add($"{key} muss positiv sein.");
    }
}

/// <summary>Abschnitt <c>ServerIdentity</c> (Spec Component 3).</summary>
public sealed class ServerIdentitySettings
{
    /// <summary>Anzeigename des Servers; leer = Maschinenname.</summary>
    public string? DisplayName { get; set; }

    /// <summary>Heartbeat-Intervall in Sekunden.</summary>
    public int HeartbeatIntervalSeconds { get; set; } = 30;
}

/// <summary>Abschnitt <c>CollectionEngine</c> (Spec 3b).</summary>
public sealed class CollectionEngineSettings
{
    /// <summary>Coalescing-Fenster (ms).</summary>
    public int CoalesceWindowMs { get; set; } = 750;

    /// <summary>Korrelationsfenster (ms).</summary>
    public int CorrelationWindowMs { get; set; } = 2000;

    /// <summary>Nachlaufzeit der Korrelation (ms).</summary>
    public int CorrelationGraceMs { get; set; } = 8000;

    /// <summary>Größte tolerierte Uhrabweichung zum SQL Server (ms).</summary>
    public int MaxClockSkewMs { get; set; } = 2000;

    /// <summary>SACL-Prüfintervall (min).</summary>
    public int SaclCheckIntervalMinutes { get; set; } = 60;

    /// <summary>Berechtigungsänderungen (Event 4670) erfassen.</summary>
    public bool WatchPermissionChanges { get; set; } = true;

    /// <summary>Fehlende SACL automatisch setzen (Standard aus).</summary>
    public bool AutoRepairSacl { get; set; }

    /// <summary>Baseline beim ersten Lauf.</summary>
    public bool EnableBaselineScan { get; set; } = true;

    /// <summary>Abgleich der Ausfallzeit.</summary>
    public bool EnableDowntimeReconciliation { get; set; } = true;

    /// <summary>5145 lesen (nur auf dafür markierten Servern).</summary>
    public bool EnableFileShareAuditing { get; set; }
}

/// <summary>Abschnitt <c>EventLogScrubSettings</c> (Spec Component 3, Scrubber).</summary>
public sealed class EventLogScrubSettings
{
    /// <summary>Geplante Läufe aktiv.</summary>
    public bool EnableAutoScrub { get; set; } = true;

    /// <summary>Opt-in: Security-Log nach Sicherung leeren.</summary>
    public bool EnableClear { get; set; }

    /// <summary>Archivverzeichnis der gesicherten <c>.evtx</c>-Dateien (Pflicht bei <see cref="EnableClear"/>).</summary>
    public string? ArchiveDirectory { get; set; }

    /// <summary>Abstand der Läufe (min).</summary>
    public int ScrubIntervalMinutes { get; set; } = 10;

    /// <summary>Stapelgröße.</summary>
    public int ScrubBatchSize { get; set; } = 500;

    /// <summary>Jüngere Einträge nie bereinigen (min); leer = Standard des Scrubbers.</summary>
    public int? RetainRecentMinutes { get; set; }
}

/// <summary>Abschnitt <c>WatcherSettings</c>: Betrieb des Dienstes.</summary>
public sealed class WatcherRuntimeSettings
{
    /// <summary>Takt für Gesundheitsmeldung, Coverage- und Journal-Fortschreibung (s).</summary>
    public int MaintenanceIntervalSeconds { get; set; } = 5;

    /// <summary>Frist zum Leeren von Channel und Spool beim Herunterfahren (s).</summary>
    public int ShutdownDeadlineSeconds { get; set; } = 25;

    /// <summary>Höchstgröße des Spools (MB).</summary>
    public int SpoolMaxSizeMb { get; set; } = 2048;
}

/// <summary>Abschnitt <c>Paths</c>.</summary>
public sealed class WatcherPathSettings
{
    /// <summary>Lokales Datenverzeichnis (Spool, Journal, Identitätspuffer, Reconciliation, InstanceId).</summary>
    public string? DataDirectory { get; set; }

    /// <summary>Protokollverzeichnis; leer = <c>logs</c> im Datenverzeichnis.</summary>
    public string? LogDirectory { get; set; }
}
