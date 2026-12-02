using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>Rekonstruktions-Scan-Datenbankzugriff.</summary>
public sealed class ReconciliationStore(AuditDbContext context) : IReconciliationStore
{
    public async Task<ReconciliationScanRecord> StartScanAsync(int serverId, int shareId, string scanType = "Manual")
    {
        var scan = new ReconciliationScanRecord
        {
            MonitoredServerId = serverId,
            MonitoredShareId = shareId,
            StartedOn = DateTime.UtcNow,
            ScanType = scanType,
            Status = "Running"
        };

        context.ReconciliationScanRecords.Add(scan);
        await context.SaveChangesAsync().ConfigureAwait(false);
        return scan;
    }

    public async Task<IReadOnlyList<ReconciliationScanDto>> GetRecentAsync(int limit = 50)
    {
        var scans = await context.ReconciliationScanRecords
            .OrderByDescending(s => s.StartedOn)
            .Take(limit)
            .ToListAsync().ConfigureAwait(false);

        return scans.Select(s => new ReconciliationScanDto
        {
            Id = s.Id,
            ServerId = s.MonitoredServerId,
            ShareId = s.MonitoredShareId,
            StartedOn = s.StartedOn,
            CompletedOn = s.CompletedOn,
            ScanType = s.ScanType,
            FilesScanned = s.FilesScanned,
            DiscrepanciesFound = s.DiscrepanciesFound,
            Status = s.Status,
            Error = s.Error
        }).ToList().AsReadOnly();
    }

    public async Task ScanShareAsync(int serverId, int shareId)
    {
        var scan = await StartScanAsync(serverId, shareId, "OnDemand").ConfigureAwait(false);

        // Placeholder: In production, enumerate the share's files and compare with FileAuditEvents
        var existingEvents = await context.FileAuditEvents
            .Where(e => e.MonitoredShareId == shareId)
            .Select(e => e.FilePath)
            .ToListAsync().ConfigureAwait(false);

        scan.FilesScanned = existingEvents.Count;
        scan.DiscrepanciesFound = 0; // Placeholder — actual enumeration logic lives in the Watcher
        scan.Status = "Completed";
        scan.CompletedOn = DateTime.UtcNow;

        await context.SaveChangesAsync().ConfigureAwait(false);
    }
}
