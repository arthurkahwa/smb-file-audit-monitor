using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Schnittstelle für Rekonstruktions-Scans.</summary>
public interface IReconciliationStore
{
    Task<ReconciliationScanRecord> StartScanAsync(int serverId, int shareId, string scanType = "Manual");
    Task<IReadOnlyList<ReconciliationScanDto>> GetRecentAsync(int limit = 50);
    Task ScanShareAsync(int serverId, int shareId);
}
