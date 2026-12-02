namespace SmbFileAuditMonitor.WebApp.Features.Dtos;

/// <summary>Scan-Protokoll für Reconciliation (Spec Component 7).</summary>
public sealed class ReconciliationScanDto
{
    public long Id { get; set; }
    public int MonitoredServerId { get; set; }
    public int MonitoredShareId { get; set; }
    public DateTime StartedAt { get; set; }
    public DateTime? CompletedAt { get; set; }
    public string ScanType { get; set; } = string.Empty;
    public int FilesScanned { get; set; }
    public int DiscrepanciesFound { get; set; }
    public string Status { get; set; } = string.Empty;
    public string? Error { get; set; }
}
