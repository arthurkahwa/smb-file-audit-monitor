namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Konfigurierbare Aufbewahrungsrichtlinien.
/// </summary>
public sealed class RetentionPolicy
{
    public int Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public int RetentionDays { get; set; }
    public bool ArchiveBeforePurge { get; set; }
    public bool Enabled { get; set; } = true;
    public string? LegalBasis { get; set; }
    public DateTime UpdatedOn { get; set; }
    public string UpdatedByAdmin { get; set; } = string.Empty;
}
