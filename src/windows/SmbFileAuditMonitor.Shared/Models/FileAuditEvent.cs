namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>
/// Unveränderliche Audit-Tatsache in der Append-only-Ledger-Tabelle <c>dbo.FileAuditEvents</c>.
/// Nur INSERT (über <see cref="Data.SqlAuditEventWriter"/>), nie UPDATE/DELETE, nie über EF geschrieben.
/// Enthält keine Klaridentität: der Akteur ist nur über das Pseudonym <see cref="SubjectId"/> referenziert.
/// </summary>
public sealed class FileAuditEvent
{
    public long Id { get; set; }

    /// <summary>Bereinigter Pfad, max. 1000 Zeichen; bei Kürzung ist <see cref="PathTruncated"/> gesetzt.</summary>
    public string FilePath { get; set; } = string.Empty;

    public bool PathTruncated { get; set; }

    /// <summary>Create|Update|Delete|Rename|PermissionChange|Move (bewusst Text, kein Enum).</summary>
    public string Action { get; set; } = string.Empty;

    /// <summary>Pseudonym (FK auf <c>DataSubjects</c>), nie der Benutzername.</summary>
    public long SubjectId { get; set; }

    public DataSubject Subject { get; set; } = null!;

    /// <summary>Ereigniszeit (UTC).</summary>
    public DateTime Timestamp { get; set; }

    /// <summary>Einfügezeit (UTC), vom Server gesetzt.</summary>
    public DateTime IngestTime { get; set; }

    /// <summary>Alter Pfad bei Rename/Move (bereinigt).</summary>
    public string? OldFilePath { get; set; }

    /// <summary>Ursprungs-Dateiserver.</summary>
    public string MachineName { get; set; } = string.Empty;

    public int MonitoredShareId { get; set; }

    public MonitoredShare MonitoredShare { get; set; } = null!;

    public int MonitoredServerId { get; set; }

    public MonitoredServer MonitoredServer { get; set; } = null!;

    /// <summary>Matched|Inferred|NoSubject|NoFsEvent|Ambiguous|Reconciled (Spec 3b, Inferred: #50).</summary>
    public string AttributionState { get; set; } = string.Empty;

    /// <summary>0.0–1.0.</summary>
    public double CorrelationConfidence { get; set; }

    /// <summary>Deterministischer Idempotenzschlüssel (Spec 3b.9), eindeutig.</summary>
    public string EventKey { get; set; } = string.Empty;

    /// <summary>JSON-Array der mehrdeutigen Subjekte (nur bei <c>Ambiguous</c>).</summary>
    public string? CorrelationAmbiguity { get; set; }

    /// <summary>Optionale Client-IP aus korreliertem 5145-Ereignis.</summary>
    public string? ClientIpAddress { get; set; }

    /// <summary>1:1-ML-Bewertung aus <c>FileAuditEventScores</c>; null, solange nicht bewertet.</summary>
    public FileAuditEventScore? Score { get; set; }
}
