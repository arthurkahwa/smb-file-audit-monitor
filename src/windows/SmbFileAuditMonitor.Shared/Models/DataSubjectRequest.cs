namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Betroffenenanfrage nach DSGVO (Auskunft, Löschung …) (<c>dbo.DataSubjectRequests</c>).</summary>
public sealed class DataSubjectRequest
{
    public long Id { get; set; }

    /// <summary>Access|Erasure|Rectification|Restriction|Objection.</summary>
    public string RequestType { get; set; } = string.Empty;

    /// <summary>Zugeordnetes Subjekt; null, solange nicht zugeordnet.</summary>
    public long? SubjectId { get; set; }

    public DataSubject? Subject { get; set; }

    /// <summary>Kennung, wie vom Antragsteller angegeben.</summary>
    public string RequestedFor { get; set; } = string.Empty;

    public string RequestedByAdmin { get; set; } = string.Empty;

    public DateTime RequestedOn { get; set; }

    /// <summary>Open|InProgress|Fulfilled|Rejected.</summary>
    public string Status { get; set; } = string.Empty;

    public string? RejectionReason { get; set; }

    public DateTime? FulfilledOn { get; set; }

    /// <summary>Exportpaket bei Auskunftsanfragen.</summary>
    public string? ArtifactPath { get; set; }

    /// <summary>Frist, standardmäßig <see cref="RequestedOn"/> + 30 Tage.</summary>
    public DateTime DueOn { get; set; }
}
