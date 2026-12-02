namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Veränderliche ML-Anreicherung, 1:1 zu <see cref="FileAuditEvent"/> (<c>dbo.FileAuditEventScores</c>).</summary>
public sealed class FileAuditEventScore
{
    /// <summary>PK und FK auf <c>FileAuditEvents.Id</c>.</summary>
    public long FileAuditEventId { get; set; }

    public FileAuditEvent FileAuditEvent { get; set; } = null!;

    /// <summary>0.0–1.0.</summary>
    public double? AnomalyScore { get; set; }

    /// <summary>Low|Medium|High|Critical.</summary>
    public string? RiskLevel { get; set; }

    public bool? IsSuspicious { get; set; }

    /// <summary>Zeitpunkt der Bewertung (UTC).</summary>
    public DateTime? ScoredOn { get; set; }

    public string? ModelVersion { get; set; }
}
