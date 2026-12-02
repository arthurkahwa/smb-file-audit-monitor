namespace SmbFileAuditMonitor.Shared.Scrubbing;

/// <summary>Art eines Security-Log-Eintrags im Scrub-Journal.</summary>
public enum ScrubRecordClass
{
    /// <summary>Hat ein Ledger-Ereignis erzeugt; erst nach bestätigtem Ledger-Treffer bereinigbar.</summary>
    Ledger,

    /// <summary>Nicht zugeordnet oder fremde Freigabe (z. B. C$, ADMIN$); nur nach Alter bereinigbar.</summary>
    Noise,
}

/// <summary>Auslöser eines Laufs (<c>EventLogScrubRecords.TriggerType</c>).</summary>
public enum ScrubTrigger
{
    /// <summary>Zeitplan.</summary>
    Scheduled,

    /// <summary>Manuell.</summary>
    OnDemand,
}

/// <summary>
/// Eintrag des Scrub-Journals: ein vom Watcher vollständig verarbeiteter Security-Log-Eintrag. Das Journal darf einen
/// Eintrag erst anlegen, nachdem die daraus entstandenen Ereignisse dauerhaft im Spool liegen. Enthält nie eine Identität.
/// </summary>
/// <param name="RecordId">EventRecordID im lokalen Security-Log.</param>
/// <param name="TimeCreatedUtc">Erstellungszeit des Eintrags (UTC).</param>
/// <param name="Class">Ledger oder Rauschen.</param>
/// <param name="EventKey">Schlüssel des erzeugten Ledger-Ereignisses; bei <see cref="ScrubRecordClass.Ledger"/> Pflicht.</param>
public sealed record ScrubJournalEntry(long RecordId, DateTime TimeCreatedUtc, ScrubRecordClass Class, string? EventKey);

/// <summary>Ausgang eines Laufs im Protokoll (<c>EventLogScrubRecords.Outcome</c>).</summary>
public enum ScrubRunOutcome
{
    /// <summary>Lauf ohne Vorfall (auch Nur-Bericht).</summary>
    Completed,

    /// <summary>Sichern, Prüfen oder Leeren ist fehlgeschlagen; nichts wurde (nachweislich) verloren.</summary>
    Failed,

    /// <summary>Beim Leeren wurden Einträge oberhalb des Wasserzeichens entfernt, die nicht aufgenommen sind.</summary>
    DataAtRisk,
}

/// <summary>Lauf-Protokoll für <c>EventLogScrubRecords</c> (Server und Zeitpunkt setzt die Datenbank).</summary>
/// <param name="EventsProcessed">Geprüfte Journal-Einträge.</param>
/// <param name="EventsScrubbed">Tatsächlich bereinigte (archivierte und geleerte) Einträge; 0 im Nur-Bericht-Modus.</param>
/// <param name="RiskFromRecordId">Bei <see cref="ScrubRunOutcome.DataAtRisk"/>: erste gefährdete RecordId (keine Identität).</param>
/// <param name="RiskToRecordId">Letzte gefährdete RecordId; <c>null</c>, wenn unbekannt.</param>
public sealed record ScrubRunRecord(
    int EventsProcessed, int EventsScrubbed, ScrubTrigger Trigger, int DurationMs,
    ScrubRunOutcome Outcome = ScrubRunOutcome.Completed, long? RiskFromRecordId = null, long? RiskToRecordId = null);

/// <summary>Meldet hochkritische Vorfälle des Scrubbers (z. B. entfernte, nicht aufgenommene Einträge) an Betrieb/Alarmierung.</summary>
public interface IScrubAlertSink
{
    /// <summary>Die Exportdatei (enthält Klaridentitäten) konnte nicht gelöscht werden und liegt noch auf der Platte.</summary>
    Task ExportNotDeletedAsync(string exportFilePath, CancellationToken ct);

    /// <summary>Einträge <paramref name="fromRecordId"/> bis <paramref name="toRecordId"/> sind aus dem Live-Log entfernt und nur im Archiv vorhanden.</summary>
    Task DataAtRiskAsync(long fromRecordId, long? toRecordId, string archiveFilePath, CancellationToken ct);
}

/// <summary>Journal der verarbeiteten Einträge mit persistentem „bestätigt bis RecordId“-Wasserzeichen.</summary>
public interface IScrubJournal
{
    /// <summary>Aktuelles Wasserzeichen (0 = nichts bestätigt).</summary>
    Task<long> GetWatermarkAsync(CancellationToken ct);

    /// <summary>Liest höchstens <paramref name="max"/> Einträge mit RecordId größer <paramref name="afterRecordId"/>, aufsteigend.</summary>
    Task<IReadOnlyList<ScrubJournalEntry>> ReadAfterAsync(long afterRecordId, int max, CancellationToken ct);

    /// <summary>Hebt das Wasserzeichen an; es sinkt nie.</summary>
    Task AdvanceWatermarkAsync(long recordId, CancellationToken ct);
}

/// <summary>Fragt ab, welche EventKeys im Ledger des EIGENEN Servers vorhanden sind (nie fremde Server).</summary>
public interface ILedgerConfirmer
{
    /// <summary>Liefert die Teilmenge von <paramref name="keys"/>, die im Ledger des eigenen Servers existiert.</summary>
    Task<IReadOnlySet<string>> ConfirmAsync(IReadOnlyCollection<string> keys, CancellationToken ct);
}

/// <summary>
/// Wartung des lokalen Security-Logs. Windows kann keine Einzeleinträge löschen; die einzige zerstörende Aktion ist
/// das Leeren des ganzen Logs, das stets mit Sicherung geschieht.
/// </summary>
public interface IEventLogMaintenance
{
    /// <summary>Höchste RecordId im lokalen Security-Log; <c>null</c>, wenn nicht ermittelbar.</summary>
    Task<long?> GetNewestRecordIdAsync(CancellationToken ct);

    /// <summary>Exportiert das Log nach <paramref name="archiveFilePath"/> OHNE es zu leeren.</summary>
    Task ExportAsync(string archiveFilePath, CancellationToken ct);

    /// <summary>Höchste RecordId der Archivdatei (0 = leer); <c>null</c>, wenn die Datei nicht lesbar ist.</summary>
    Task<long?> ReadArchiveMaxRecordIdAsync(string archiveFilePath, CancellationToken ct);

    /// <summary>
    /// Löscht die vom Scrubber erzeugte Exportdatei (vorhanden oder halb geschrieben) und prüft, dass sie weg ist;
    /// fehlende Datei ist kein Fehler. Fremde Pfade, Reparse-Points und Dateien außerhalb des geprüften Verzeichnisses werden abgelehnt.
    /// </summary>
    Task DeleteExportAsync(string exportFilePath, CancellationToken ct);

    /// <summary>Löscht Scrubber-Dateien (Namensmuster) im geprüften Verzeichnis, die vor <paramref name="cutoffUtc"/> zuletzt geändert wurden; liefert die Anzahl.</summary>
    Task<int> DeleteArchivesOlderThanAsync(string directory, DateTime cutoffUtc, CancellationToken ct);

    /// <summary>Leert das Log und sichert dabei den Inhalt nach <paramref name="backupFilePath"/> (nie ohne Sicherung).</summary>
    Task ClearWithBackupAsync(string backupFilePath, CancellationToken ct);
}

/// <summary>Schreibt einen Lauf nach <c>EventLogScrubRecords</c>.</summary>
public interface IScrubRecorder
{
    /// <summary>Protokolliert den Lauf.</summary>
    Task RecordAsync(ScrubRunRecord record, CancellationToken ct);
}

/// <summary>Ergebnis eines Laufs.</summary>
public enum ScrubOutcome
{
    /// <summary>Scrubber ausgeschaltet; nichts geschehen.</summary>
    Disabled,

    /// <summary>Geprüft und berichtet, nichts gelöscht.</summary>
    ReportOnly,

    /// <summary>Archiviert und geleert.</summary>
    Cleared,

    /// <summary>Archivieren/Leeren ist fehlgeschlagen.</summary>
    Failed,

    /// <summary>Geleert, aber Einträge oberhalb des Wasserzeichens wurden mitentfernt und sind nur im Archiv; Alarm ausgelöst.</summary>
    DataAtRisk,
}

/// <summary>Grund, warum nicht geleert wurde.</summary>
public enum ClearSkipReason
{
    /// <summary>Es wurde geleert oder der Lauf war aus.</summary>
    None,

    /// <summary>Leeren ist nicht freigeschaltet (Standard).</summary>
    ClearDisabled,

    /// <summary>Kein bestätigter Eintrag.</summary>
    NothingEligible,

    /// <summary>Spool nicht leer: noch nicht zugestellte Ereignisse.</summary>
    SpoolNotEmpty,

    /// <summary>Neuester Eintrag im Log nicht ermittelbar.</summary>
    NewestRecordUnknown,

    /// <summary>Das Log enthält Einträge oberhalb des Wasserzeichens (nicht bestätigt oder unverarbeitet).</summary>
    NewerRecordsPresent,

    /// <summary>Archivieren oder Leeren ist fehlgeschlagen.</summary>
    MaintenanceFailed,

    /// <summary>Exportdatei nicht lesbar: nicht geleert.</summary>
    ArchiveUnreadable,

    /// <summary>Die Exportdatei enthält Einträge oberhalb des Wasserzeichens: nicht geleert.</summary>
    ArchiveNewerThanWatermark,

    /// <summary>Beim Leeren gingen unbestätigte Einträge aus dem Live-Log (Alarm, Archiv vorhanden).</summary>
    DataAtRisk,
}

/// <summary>Ergebnis eines Scrub-Laufs.</summary>
/// <param name="Processed">Geprüfte Journal-Einträge.</param>
/// <param name="Scrubbed">Bereinigte Einträge (0 ohne Leeren).</param>
/// <param name="Watermark">Wasserzeichen nach dem Lauf.</param>
public sealed record ScrubResult(
    ScrubOutcome Outcome, ClearSkipReason SkipReason, int Processed, int Scrubbed, long Watermark);
