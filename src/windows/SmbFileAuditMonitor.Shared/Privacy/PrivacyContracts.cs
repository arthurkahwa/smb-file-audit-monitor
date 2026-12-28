namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>Eintrag für <c>dbo.AppAuditLog</c>; <c>Detail</c> darf nie eine Klaridentität enthalten.</summary>
public sealed record AppAuditEntry(
    string ActorName,
    string Action,
    string ResourceType,
    string ResourceId,
    string? Detail,
    string Result,
    string? SourceIpAddress = null);

/// <summary>Schreibzugriff auf das Anwendungs-Audit-Log der Admin-Aktionen.</summary>
public interface IAppAuditLog
{
    /// <summary>Hängt den Eintrag an; wirft bei Fehlern (kein stilles Verschlucken).</summary>
    Task WriteAsync(AppAuditEntry entry, CancellationToken ct);
}

/// <summary>Zeile aus <c>DataSubjects</c> einschließlich Klaridentität (nach dem Shred null).</summary>
public sealed record SubjectRecord(
    long Id,
    string? UserName,
    string? DisplayName,
    string? Sid,
    DateTime FirstSeen,
    DateTime LastSeen,
    bool LegalHold,
    DateTime? ErasedOn);

/// <summary>Ein Ledger-Ereignis des Betroffenen im Auskunftsexport.</summary>
public sealed record DsarEvent(
    long Id,
    DateTime Timestamp,
    string Action,
    string FilePath,
    string? OldFilePath,
    string MachineName,
    string AttributionState);

/// <summary>Ergebnis eines Shred-Versuchs.</summary>
public enum ShredOutcome
{
    /// <summary>Identität wurde entfernt.</summary>
    Shredded,

    /// <summary>Subjekt existiert nicht.</summary>
    NotFound,

    /// <summary>Bereits geschreddert.</summary>
    AlreadyErased,

    /// <summary>Reserviertes Systemsubjekt (UNKNOWN, SYSTEM) wird nie geschreddert.</summary>
    Reserved,

    /// <summary>Legal Hold blockiert die Löschung.</summary>
    LegalHold,

    /// <summary>Offener Betroffenenantrag blockiert die Löschung.</summary>
    OpenRequest,
}

/// <summary>Administrativer Zugriff auf <c>DataSubjects</c> (Auflösung, Shred, Export) für die WebApp.</summary>
public interface IDataSubjectAdminStore
{
    /// <summary>Subjekt samt Identität oder <c>null</c>.</summary>
    Task<SubjectRecord?> GetAsync(long subjectId, CancellationToken ct);

    /// <summary>Mehrere Subjekte in einer Abfrage (Namensauflösung beim Lesen, Issue #85); unbekannte Ids fehlen im Ergebnis.</summary>
    Task<IReadOnlyDictionary<long, SubjectRecord>> GetManyAsync(IReadOnlyCollection<long> subjectIds, CancellationToken ct);

    /// <summary>Aktive (nicht geschredderte) Subjekte mit Namen, nach Anzeigename sortiert, für die Filterauswahl.</summary>
    Task<IReadOnlyList<SubjectRecord>> ListActiveAsync(int limit, CancellationToken ct);

    /// <summary>Entfernt die Klaridentität (Crypto-Shred), sofern weder Legal Hold noch offener Antrag besteht.</summary>
    Task<ShredOutcome> ShredAsync(long subjectId, CancellationToken ct);

    /// <summary>Ids der Subjekte, deren Aufbewahrungsfrist abgelaufen ist (ohne Hold, ohne offenen Antrag).</summary>
    Task<IReadOnlyList<long>> ListShredEligibleAsync(int retentionDays, CancellationToken ct);

    /// <summary>Alle Ledger-Ereignisse des Subjekts, aufsteigend nach Id.</summary>
    Task<IReadOnlyList<DsarEvent>> ReadEventsAsync(long subjectId, CancellationToken ct);
}
