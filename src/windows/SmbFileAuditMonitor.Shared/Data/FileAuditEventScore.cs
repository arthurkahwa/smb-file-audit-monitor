namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Append-Only-Tamper-Evidence. Separate Tabelle für mutable ML-Scores.
/// </summary>
public sealed class FileAuditEventScore
{
    public long FileAuditEventId { get; set; }
    public FileAuditEvent FileAuditEvent { get; set; } = null!;
    public double? AnomalyScore { get; set; }
    public string? RiskLevel { get; set; }
    public bool? IsSuspicious { get; set; }
    public DateTime? ScoredOn { get; set; }
    public string? ModelVersion { get; set; }
}
