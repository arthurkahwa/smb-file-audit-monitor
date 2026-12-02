namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Periodische Auftragsaufnahme (Share-Enumeration) zum Schließen von Lücken
/// die durch FSW-Event-Verlust entstehen können.
/// </summary>
public sealed class ReconciliationScanRecord
{
    public long Id { get; set; }
    public int MonitoredServerId { get; set; }
    public int MonitoredShareId { get; set; }
    public DateTime StartedOn { get; set; }
    public DateTime? CompletedOn { get; set; }
    public string ScanType { get; set; } = "Scheduled";
    public int FilesScanned { get; set; }
    public int DiscrepanciesFound { get; set; }
    public string Status { get; set; } = "Running";
    public string? Error { get; set; }
}
