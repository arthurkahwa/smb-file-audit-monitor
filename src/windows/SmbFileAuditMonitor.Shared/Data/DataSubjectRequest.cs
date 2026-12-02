namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// DSGVO-Betroffenenrechte: Access/Erasure/Rectification/Restriction/Objection.
/// </summary>
public sealed class DataSubjectRequest
{
    public long Id { get; set; }
    public string RequestType { get; set; } = string.Empty;
    public long? SubjectId { get; set; }
    public string RequestedFor { get; set; } = string.Empty;
    public string RequestedByAdmin { get; set; } = string.Empty;
    public DateTime RequestedOn { get; set; }
    public string Status { get; set; } = "Open";
    public string? RejectionReason { get; set; }
    public DateTime? FulfilledOn { get; set; }
    public string? ArtifactPath { get; set; }
    public DateTime DueOn { get; set; }
}
