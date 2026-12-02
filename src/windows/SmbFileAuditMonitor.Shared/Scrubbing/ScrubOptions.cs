namespace SmbFileAuditMonitor.Shared.Scrubbing;

/// <summary>
/// Konfiguration des Event-Log-Scrubbers (#25). Alle Standardwerte sind konservativ: die zerstörende Aktion
/// (Sichern und Leeren des Security-Logs) ist ausgeschaltet.
/// </summary>
public sealed class ScrubOptions
{
    /// <summary>Scrubber insgesamt (Prüfen und Berichten) aktiv.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Opt-in: Security-Log nach Sicherung leeren. Standard aus.</summary>
    public bool ClearEnabled { get; set; }

    /// <summary>Lokales Verzeichnis für die gesicherten <c>.evtx</c>-Dateien; Pflicht, wenn <see cref="ClearEnabled"/>.</summary>
    public string? ArchiveDirectory { get; set; }

    /// <summary>Einträge jünger als dieser Abstand werden nie bereinigt oder bestätigt abgefragt.</summary>
    public TimeSpan SafetyMargin { get; set; } = TimeSpan.FromHours(24);

    /// <summary>Rauschen (nicht zugeordnet, fremde Freigaben) wird erst ab diesem Alter bereinigt.</summary>
    public TimeSpan NoiseMaxAge { get; set; } = TimeSpan.FromDays(30);

    /// <summary>Aufbewahrung der Scrubber-Dateien im Archivverzeichnis (Restdatei bei DataAtRisk) in Tagen; danach gelöscht.</summary>
    public int ExportRetentionDays { get; set; } = 30;

    /// <summary>Größe der Ledger-Abfragen und Journal-Seiten (1 bis 1000).</summary>
    public int BatchSize { get; set; } = 500;

    /// <summary>Obergrenze geprüfter Einträge je Lauf.</summary>
    public int MaxEntriesPerRun { get; set; } = 50_000;

    /// <summary>Kleinster zulässiger Sicherheitsabstand.</summary>
    public static readonly TimeSpan MinimumSafetyMargin = TimeSpan.FromHours(1);

    /// <summary>Größte zulässige Stapelgröße (Tabellentyp-Parameter der Prozedur).</summary>
    public const int MaxBatchSize = 1000;

    /// <summary>Wirft <see cref="ArgumentException"/> bei unzulässiger Konfiguration (fail-closed).</summary>
    public void Validate()
    {
        if (SafetyMargin < MinimumSafetyMargin)
            throw new ArgumentException("Sicherheitsabstand zu kurz (mindestens 1 Stunde).", nameof(SafetyMargin));
        if (NoiseMaxAge < SafetyMargin)
            throw new ArgumentException("Altersgrenze für Rauschen darf den Sicherheitsabstand nicht unterschreiten.", nameof(NoiseMaxAge));
        if (BatchSize is < 1 or > MaxBatchSize)
            throw new ArgumentException("Stapelgröße muss zwischen 1 und 1000 liegen.", nameof(BatchSize));
        if (ExportRetentionDays < 1)
            throw new ArgumentException("Aufbewahrung muss mindestens 1 Tag betragen.", nameof(ExportRetentionDays));
        if (MaxEntriesPerRun < 1)
            throw new ArgumentException("Obergrenze je Lauf muss positiv sein.", nameof(MaxEntriesPerRun));
        if (ClearEnabled && !ArchivePathPolicy.IsValidDirectory(ArchiveDirectory))
            throw new ArgumentException("Leeren erfordert ein gültiges lokales Archivverzeichnis.", nameof(ArchiveDirectory));
    }
}
