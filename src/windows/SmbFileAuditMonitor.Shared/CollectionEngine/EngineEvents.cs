namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>Art der Rohänderung aus dem FileSystemWatcher.</summary>
public enum FsChangeKind
{
    /// <summary>Datei/Ordner angelegt.</summary>
    Created,
    /// <summary>Inhalt oder Attribute geändert.</summary>
    Changed,
    /// <summary>Gelöscht.</summary>
    Deleted,
    /// <summary>Umbenannt (<see cref="RawFsEvent.OldPath"/> gesetzt).</summary>
    Renamed,
}

/// <summary>Herkunft einer Benutzerzuordnung (Spec 3b.4 Punkt 6).</summary>
public enum AttributionState
{
    /// <summary>FSW- und Security-Event eindeutig gepaart.</summary>
    Matched,
    /// <summary>FSW-Event ohne Security-Event nach Grace-Periode → Subjekt „UNKNOWN“.</summary>
    NoSubject,
    /// <summary>Security-Event ohne FSW-Event nach Grace-Periode.</summary>
    NoFsEvent,
    /// <summary>Mehrere Benutzer kamen in Frage; frühester wurde zugeordnet.</summary>
    Ambiguous,
    /// <summary>
    /// Nach einer Ausfallzeit aus Security-Log und Baseline-Vergleich rekonstruiert (Spec 3b.6). Das Subjekt stammt, soweit
    /// vorhanden, aus dem noch erhaltenen Log; überschreibt nie eine Live-Zeile (EventKey-Idempotenz).
    /// </summary>
    Reconciled,
    /// <summary>
    /// Benutzer nur mittelbar belegt: kein Security-Ereignis am eigenen Pfad, sondern der Zugriff zum Anlegen
    /// (AddFile/AddSubdirectory) am Elternordner (#50, typisch für Ordner-Anlagen). Ehrlich getrennt von
    /// <see cref="Matched"/>, weil derselbe Zugriff auch eine andere Anlage im Ordner belegen könnte.
    /// </summary>
    Inferred,
}

/// <summary>Rohereignis aus dem FileSystemWatcher (Pfad, kein Benutzer).</summary>
public sealed record RawFsEvent(string Path, FsChangeKind Kind, DateTime Timestamp, string? OldPath = null);

/// <summary>Nach Coalescing zusammengefasstes logisches Dateiereignis.</summary>
/// <param name="CanonicalPath">Vergleichsschlüssel gemäß <see cref="IPathNormalizer.Canonical"/>.</param>
/// <param name="DisplayPath">Originalschreibweise zur Anzeige.</param>
/// <param name="Recovered">Nicht vom FileSystemWatcher geliefert, sondern per Rescan nach einem Überlauf
/// rekonstruiert (Spec 3b.7).</param>
/// <param name="IsDirectory">Der Pfad ist ein Ordner (beim Coalescing ermittelt, nur für Änderungen); steuert, dass reine
/// Änderungszeit-Meldungen auf Ordnern ohne Attribut-/ACL-Nachweis verworfen werden (#50).</param>
public sealed record LogicalFsEvent(
    string CanonicalPath,
    string DisplayPath,
    FileAction Action,
    DateTime Timestamp,
    string? OldPath = null,
    bool Recovered = false,
    bool IsDirectory = false);

/// <summary>Handelnde Identität aus dem Security-Log; verlässt den Prozess nur in Richtung <c>DataSubject</c>.</summary>
public sealed record SubjectIdentity(string Sid, string UserName);

/// <summary>Security-Log-Ereignis 4656/4660/4663/4670.</summary>
/// <param name="RecordId">EventRecordID im lokalen Security-Log; Grundlage des Scrub-Journals (#25). <c>null</c>, wenn unbekannt.</param>
public sealed record SecurityAuditEvent(
    int EventId,
    string ObjectName,
    uint AccessMask,
    SubjectIdentity Subject,
    DateTime Timestamp,
    long? RecordId = null);

/// <summary>Verweis auf einen Security-Log-Eintrag, aus dem ein korreliertes Ereignis entstanden ist (ohne Inhalt).</summary>
/// <param name="RecordId">EventRecordID.</param>
/// <param name="TimeCreatedUtc">Erstellungszeit des Eintrags (UTC).</param>
public sealed record SecurityRecordRef(long RecordId, DateTime TimeCreatedUtc);

/// <summary>
/// Ergebnis der Korrelation. Enthält die Klaridentität nur im Speicher; die Folgestufe ersetzt sie durch
/// den <c>SubjectKey</c> und puffert sie nur verschlüsselt, bevor das Ereignis persistiert wird
/// (DSGVO, Spec 3b.4 Punkt 3, #40).
/// </summary>
/// <param name="Recovered">Per Rescan nach FSW-Überlauf rekonstruiert (Spec 3b.7).</param>
/// <param name="SourceRecords">Security-Log-Einträge, die in dieses Ereignis eingegangen sind (Scrub-Journal, #42);
/// <c>null</c>, wenn keiner eine RecordId trug.</param>
/// <param name="SecurityGap">Ohne Subjekt, weil das Security-Log in diesem Zeitfenster eine bestätigte Lücke hatte
/// (Spec 3b.7); Hinweis zur Einordnung von <see cref="AttributionState.NoSubject"/>.</param>
public sealed record CorrelatedEvent(
    string CanonicalPath,
    string DisplayPath,
    FileAction Action,
    DateTime Timestamp,
    string? OldPath,
    SubjectIdentity? Subject,
    AttributionState AttributionState,
    double CorrelationConfidence,
    IReadOnlyList<SubjectIdentity> AmbiguousCandidates,
    bool Recovered = false,
    bool SecurityGap = false,
    IReadOnlyList<SecurityRecordRef>? SourceRecords = null);
