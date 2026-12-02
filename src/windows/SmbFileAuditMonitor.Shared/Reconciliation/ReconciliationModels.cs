namespace SmbFileAuditMonitor.Shared.Reconciliation;

/// <summary>Anlass eines Abgleichslaufs (<c>ReconciliationScanRecords.ScanType</c>).</summary>
public enum ReconciliationScanType
{
    /// <summary>Beim Start des Dienstes nach einer Ausfallzeit.</summary>
    Startup,

    /// <summary>Planmäßiger Lauf.</summary>
    Scheduled,

    /// <summary>Gezieltes Schließen einer erkannten Lücke.</summary>
    GapFill,
}

/// <summary>Ausgang eines Laufs (<c>ReconciliationScanRecords.Status</c>; „Running“ wird nicht geschrieben).</summary>
public enum ReconciliationRunStatus
{
    /// <summary>Alle Teilschritte erfolgreich.</summary>
    Completed,

    /// <summary>Mindestens ein Teilschritt ist fehlgeschlagen; es wird nichts als abgedeckt ausgewiesen, was es nicht ist.</summary>
    Failed,
}

/// <summary>Ein Eintrag des Baseline-Manifests (Spec 3b.6). Enthält keine Benutzerdaten.</summary>
/// <param name="CanonicalPath">Vergleichsschlüssel gemäß <c>IPathNormalizer.Canonical</c>.</param>
/// <param name="DisplayPath">Originalschreibweise.</param>
/// <param name="IsDirectory">Ordner (ohne Größe und Hash).</param>
/// <param name="Length">Größe in Byte.</param>
/// <param name="LastWriteUtc">Letzter Schreibzeitpunkt (UTC).</param>
/// <param name="Sha256">SHA-256 (hex, klein) nur für kleine Dateien, sonst <c>null</c>.</param>
public sealed record BaselineEntry(
    string CanonicalPath, string DisplayPath, bool IsDirectory, long Length, DateTime LastWriteUtc, string? Sha256);

/// <summary>Baseline-Manifest einer Freigabe.</summary>
/// <param name="Entries">Bekannte Dateien und Ordner.</param>
/// <param name="UncertainDirectories">Kanonische Pfade von Verzeichnissen, die beim Erfassen nicht lesbar waren.</param>
/// <param name="CapturedOn">Zeitpunkt der Erfassung (UTC).</param>
public sealed record BaselineManifest(
    IReadOnlyList<BaselineEntry> Entries, IReadOnlyList<string> UncertainDirectories, DateTime CapturedOn);

/// <summary>
/// Abdeckung einer Freigabe (Spec 3b.6): bis wohin die Überwachung lückenlos war und bis wohin rekonstruiert wurde.
/// </summary>
/// <param name="ShareId">Id der Freigabe.</param>
/// <param name="LastSeenRecordId">Höchste Security-Log-RecordId, bis zu der alles erfasst oder nachgespielt ist.</param>
/// <param name="LastMonitoredOn">Letzter Zeitpunkt kontinuierlicher Live-Überwachung (UTC).</param>
/// <param name="LastReconciledOn">Ende des letzten erfolgreichen Abgleichs (UTC).</param>
/// <param name="ReconstructedThroughOn">Bis hierher wurden Ereignisse rekonstruiert statt live erfasst (UTC).</param>
/// <param name="KnownLostRecords">Beim letzten Abgleich festgestellte, nicht mehr vorhandene Log-Einträge.</param>
public sealed record ShareCoverage(
    int ShareId,
    long? LastSeenRecordId,
    DateTime? LastMonitoredOn,
    DateTime? LastReconciledOn,
    DateTime? ReconstructedThroughOn,
    long KnownLostRecords);

/// <summary>Ausdehnung des Security-Logs (älteste und neueste vorhandene RecordId).</summary>
public sealed record SecurityLogExtent(long OldestRecordId, long NewestRecordId);

/// <summary>Protokollsatz eines Laufs für <c>ReconciliationScanRecords</c>. Enthält weder Pfade noch Identitäten.</summary>
/// <param name="Error">Kurzbeschreibung mit Typnamen von Ausnahmen, nie deren Meldungstext.</param>
public sealed record ReconciliationRunRecord(
    int ShareId,
    DateTime StartedOn,
    DateTime CompletedOn,
    ReconciliationScanType ScanType,
    int FilesScanned,
    int DiscrepanciesFound,
    ReconciliationRunStatus Status,
    string? Error);

/// <summary>Ergebnis eines Laufs.</summary>
/// <param name="Status">Gesamtausgang.</param>
/// <param name="EventsEmitted">An die Pipeline übergebene rekonstruierte Ereignisse.</param>
/// <param name="FilesScanned">Aufgelistete Einträge des Baums (0 ohne Baumlauf).</param>
/// <param name="ReplayedSecurityEvents">Aus dem Security-Log nachgespielte Einträge.</param>
/// <param name="UnresolvedDeletes">Löschungen (4660), deren Pfad nicht mehr ermittelbar war; nicht gemeldet.</param>
/// <param name="KnownLostRecords">Nicht mehr vorhandene Log-Einträge zwischen Watermark und ältestem Eintrag.</param>
/// <param name="BaselineCreated">Erstmals ein Manifest geschrieben.</param>
/// <param name="RunRecorded">Der Lauf wurde in <c>ReconciliationScanRecords</c> protokolliert.</param>
public sealed record ReconciliationOutcome(
    ReconciliationRunStatus Status,
    int EventsEmitted,
    int FilesScanned,
    int ReplayedSecurityEvents,
    int UnresolvedDeletes,
    long KnownLostRecords,
    bool BaselineCreated,
    bool RunRecorded);

/// <summary>Grenzen und Schalter des Abgleichs (Spec 3b.6, <c>CollectionEngine</c>-Konfiguration).</summary>
public sealed class ReconciliationOptions
{
    /// <summary>Beim ersten Lauf einer Freigabe ein Baseline-Manifest erfassen.</summary>
    public bool EnableBaselineScan { get; init; } = true;

    /// <summary>Nach einer Lücke Security-Log nachspielen und Baum gegen das Manifest vergleichen.</summary>
    public bool EnableDowntimeReconciliation { get; init; } = true;

    /// <summary>Größte Datei, deren Inhalt gehasht wird; größere erhalten nur Pfad, Größe und Zeit.</summary>
    public long MaxHashFileBytes { get; init; } = 4L * 1024 * 1024;

    /// <summary>Obergrenze der Manifesteinträge je Freigabe; darüber schlägt der Lauf fehl, statt abzuschneiden.</summary>
    public int MaxManifestEntries { get; init; } = 2_000_000;

    /// <summary>Obergrenze nachgespielter Log-Einträge je Lauf; darüber ist der Lauf unvollständig und der Watermark bleibt.</summary>
    public int MaxReplayEvents { get; init; } = 200_000;

    /// <summary>Obergrenze der aus dem Baumvergleich abgeleiteten Ereignisse je Lauf.</summary>
    public int MaxDiffEvents { get; init; } = 1_000_000;

    /// <summary>Größe der Korrelationsstapel (begrenzt den Aufwand der paarweisen Zuordnung).</summary>
    public int CorrelationBatchSize { get; init; } = 2_000;

    /// <summary>Prüft die Werte.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Eine Grenze ist nicht positiv.</exception>
    public void Validate()
    {
        ArgumentOutOfRangeException.ThrowIfNegative(MaxHashFileBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxManifestEntries);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxReplayEvents);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxDiffEvents);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(CorrelationBatchSize);
    }
}
