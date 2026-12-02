namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Abgleichslauf über eine Freigabe zum Schließen von Lücken (<c>dbo.ReconciliationScanRecords</c>).</summary>
public sealed class ReconciliationScanRecord
{
    public long Id { get; set; }

    public int MonitoredServerId { get; set; }

    public int MonitoredShareId { get; set; }

    public DateTime StartedOn { get; set; }

    public DateTime? CompletedOn { get; set; }

    /// <summary>Startup|Scheduled|GapFill.</summary>
    public string ScanType { get; set; } = string.Empty;

    public int FilesScanned { get; set; }

    public int DiscrepanciesFound { get; set; }

    /// <summary>Running|Completed|Failed.</summary>
    public string Status { get; set; } = string.Empty;

    public string? Error { get; set; }
}
