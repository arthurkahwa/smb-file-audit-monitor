namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Append-Only-Ledger-Fact — alle Datenfelder immutable.
/// ML-Scores in separater Tabelle FileAuditEventScores.
/// GDPR: nur Pseudonym SubjectId, keine Klartext-Identität.
/// </summary>
public sealed class FileAuditEvent
{
    public long Id { get; set; }
    public string FilePath { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public long SubjectId { get; set; }
    public DateTime Timestamp { get; set; }
    public string? OldFilePath { get; set; }
    public string MachineName { get; set; } = string.Empty;
    public int MonitoredShareId { get; set; }
    public int MonitoredServerId { get; set; }
    public string AttributionState { get; set; } = "Matched";
    public double CorrelationConfidence { get; set; }
    public string EventKey { get; set; } = string.Empty;
    public string? ClientIpAddress { get; set; }

    // Navigation
    public FileAuditEventScore? Score { get; set; }
    public DataSubject? DataSubject { get; set; }
    public MonitoredShare? MonitoredShare { get; set; }
    public MonitoredServer? MonitoredServer { get; set; }
}
